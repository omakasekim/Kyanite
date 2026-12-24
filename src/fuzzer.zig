//! Coverage-guided fuzzing loop on top of the snapshot engine.
//!
//! Every execution runs the target against the sandbox, rolls the sandbox
//! back, and classifies the edge trace into hit-count buckets. Inputs that
//! reach a new edge or a new bucket join the corpus. The scheduler favours
//! a minimal set of corpus entries that together cover every edge seen
//! (smallest input per edge), and spends more havoc rounds on fresh,
//! favoured and coverage-rich entries. Crashes and hangs are deduplicated by
//! signature, keeping the smallest reproducer, and can be minimized with
//! delta debugging. Given the same seed, configuration, seeds and execution
//! budget, a run is fully deterministic.

const std = @import("std");
const snapshot = @import("snapshot.zig");
const coverage = @import("coverage.zig");
const mutator = @import("mutator.zig");
const target_mod = @import("target.zig");
const minimize_mod = @import("minimize.zig");

pub const FuzzResult = snapshot.FuzzResult;
const NONE: u32 = std.math.maxInt(u32);

pub const Config = struct {
    seed: u64 = 0x4B59_414E,
    max_len: usize = 1024,
    pages: usize = 16,
    /// When false the corpus never grows past the seeds (blind mutation),
    /// which is useful as a baseline.
    coverage_guided: bool = true,
    /// Use `auditRollback` so writes that bypass dirty tracking are repaired.
    audit: bool = false,
    step_limit: u32 = 4096,
    dict: []const []const u8 = &.{},
    max_stack_pow: u3 = 4,
    /// Return from `run` as soon as the first crash or hang is recorded.
    stop_on_finding: bool = false,
    /// Called during `run` after each round of mutations of one corpus entry,
    /// for example to save new inputs while a long run is still going.
    observer: ?Observer = null,
};

pub const Observer = struct {
    ctx: *anyopaque,
    notify: *const fn (ctx: *anyopaque, fuzzer: *const Fuzzer) void,
};

pub const Entry = struct {
    data: []u8,
    edges: []coverage.EdgeIndex,
    path_hash: u64,
    found_at: u64,
    depth: u32,
    times_fuzzed: u32 = 0,
    favored: bool = false,
};

pub const Finding = struct {
    kind: FuzzResult,
    site: u32,
    signature: u64,
    path_hash: u64,
    input: []u8,
    hits: u64,
    first_exec: u64,
    minimized: bool = false,
};

pub const Stats = struct {
    execs: u64 = 0,
    crashes: u64 = 0,
    hangs: u64 = 0,
    new_edge_inputs: u64 = 0,
    new_bucket_inputs: u64 = 0,
    cycles: u64 = 0,
    untracked_pages_repaired: u64 = 0,
    page_restores: u64 = 0,
    minimize_execs: u64 = 0,
};

pub const Execution = struct {
    result: FuzzResult,
    site: u32,
    path_hash: u64,
};

pub const Fuzzer = struct {
    gpa: std.mem.Allocator,
    cfg: Config,
    target: *const target_mod.Target,
    engine: snapshot.SnapshotEngine,
    cov: coverage.CoverageMap,
    virgin: coverage.VirginMap,
    havoc: mutator.Havoc,
    sched: std.Random.DefaultPrng,
    corpus: std.ArrayList(Entry),
    findings: std.ArrayList(Finding),
    finding_index: std.AutoHashMapUnmanaged(u64, usize),
    /// For each edge, the corpus entry with the smallest input hitting it.
    top_rated: []u32,
    /// Edges that have a top-rated entry, in discovery order.
    rated_edges: std.ArrayList(coverage.EdgeIndex),
    covered_scratch: []bool,
    favored_dirty: bool,
    pending_favored: usize,
    cursor: usize,
    input_buf: []u8,
    stats: Stats,

    pub fn init(gpa: std.mem.Allocator, target: *const target_mod.Target, cfg: Config) !Fuzzer {
        if (cfg.max_len == 0) return error.InvalidMaxLen;
        var engine = try snapshot.SnapshotEngine.init(gpa, @max(cfg.pages, target.min_pages));
        errdefer engine.deinit();
        var cov = try coverage.CoverageMap.init(gpa);
        errdefer cov.deinit(gpa);
        var virgin = try coverage.VirginMap.init(gpa);
        errdefer virgin.deinit(gpa);
        const top_rated = try gpa.alloc(u32, coverage.MAP_SIZE);
        errdefer gpa.free(top_rated);
        @memset(top_rated, NONE);
        const covered = try gpa.alloc(bool, coverage.MAP_SIZE);
        errdefer gpa.free(covered);
        @memset(covered, false);
        const input_buf = try gpa.alloc(u8, cfg.max_len);

        return .{
            .gpa = gpa,
            .cfg = cfg,
            .target = target,
            .engine = engine,
            .cov = cov,
            .virgin = virgin,
            .havoc = mutator.Havoc.init(cfg.seed, cfg.dict),
            .sched = std.Random.DefaultPrng.init(cfg.seed ^ 0x5CED_5CED_5CED_5CED),
            .corpus = .empty,
            .findings = .empty,
            .finding_index = .empty,
            .top_rated = top_rated,
            .rated_edges = .empty,
            .covered_scratch = covered,
            .favored_dirty = false,
            .pending_favored = 0,
            .cursor = 0,
            .input_buf = input_buf,
            .stats = .{},
        };
    }

    pub fn deinit(self: *Fuzzer) void {
        for (self.corpus.items) |e| {
            self.gpa.free(e.data);
            self.gpa.free(e.edges);
        }
        self.corpus.deinit(self.gpa);
        for (self.findings.items) |f| self.gpa.free(f.input);
        self.findings.deinit(self.gpa);
        self.finding_index.deinit(self.gpa);
        self.rated_edges.deinit(self.gpa);
        self.gpa.free(self.top_rated);
        self.gpa.free(self.covered_scratch);
        self.gpa.free(self.input_buf);
        self.virgin.deinit(self.gpa);
        self.cov.deinit(self.gpa);
        self.engine.deinit();
    }

    /// Runs the target once and restores the sandbox. The classified trace
    /// stays in `self.cov` until the next execution.
    pub fn execute(self: *Fuzzer, input: []const u8) Execution {
        self.cov.reset();
        var ctx = target_mod.ExecContext{ .engine = &self.engine, .cov = &self.cov, .step_limit = self.cfg.step_limit };
        const before = self.engine.page_restores;
        const res = self.target.run(&ctx, input);
        if (self.cfg.audit) {
            self.stats.untracked_pages_repaired += self.engine.auditRollback();
        } else {
            self.engine.rollback();
        }
        self.stats.page_restores += self.engine.page_restores - before;
        self.cov.classify();
        return .{ .result = res, .site = if (res == .ok) 0 else ctx.site, .path_hash = self.cov.pathHash() };
    }

    /// Executes a seed and adds it to the corpus unless it crashes or hangs
    /// (then it is recorded as a finding). Seeds longer than `max_len` are
    /// truncated.
    pub fn addSeed(self: *Fuzzer, seed: []const u8) !void {
        const data = seed[0..@min(seed.len, self.cfg.max_len)];
        const ex = self.execute(data);
        self.stats.execs += 1;
        if (ex.result != .ok) {
            try self.recordFinding(data, ex);
            return;
        }
        const novelty = self.virgin.check(&self.cov, true);
        self.countNovelty(novelty);
        try self.addEntry(data, ex.path_hash, 0);
    }

    /// Runs mutation rounds until `iterations` more executions have been
    /// spent. Uses a single empty-ish seed if the corpus is empty.
    pub fn run(self: *Fuzzer, iterations: u64) !void {
        if (self.corpus.items.len == 0) try self.addSeed("\x00");
        if (self.corpus.items.len == 0) {
            // Even the default seed crashed; fall back to an empty input. It
            // must run first: an entry takes the edges of the last execution.
            const ex = self.execute("");
            self.stats.execs += 1;
            if (ex.result != .ok) {
                try self.recordFinding("", ex);
                self.cov.reset();
            } else self.countNovelty(self.virgin.check(&self.cov, true));
            try self.addEntry("", ex.path_hash, 0);
        }
        const stop = self.stats.execs +| iterations;
        var input = mutator.Input{ .buf = self.input_buf, .len = 0 };
        while (self.stats.execs < stop and !self.stopRequested()) {
            const idx = self.nextEntry();
            const parent = self.corpus.items[idx];
            const rounds = self.energy(parent);
            var r: u32 = 0;
            while (r < rounds and self.stats.execs < stop and !self.stopRequested()) : (r += 1) {
                input.set(parent.data);
                const splice_src: ?[]const u8 = if (self.corpus.items.len > 1)
                    self.corpus.items[self.sched.random().uintLessThan(usize, self.corpus.items.len)].data
                else
                    null;
                _ = self.havoc.mutate(&input, splice_src, self.cfg.max_stack_pow);
                try self.evaluate(input.slice(), parent.depth + 1);
            }
            const e = &self.corpus.items[idx];
            if (e.times_fuzzed == 0 and e.favored and self.pending_favored > 0) self.pending_favored -= 1;
            e.times_fuzzed +|= 1;
            if (self.cfg.observer) |o| o.notify(o.ctx, self);
        }
    }

    fn stopRequested(self: *const Fuzzer) bool {
        return self.cfg.stop_on_finding and self.findings.items.len > 0;
    }

    fn evaluate(self: *Fuzzer, data: []const u8, depth: u32) !void {
        const ex = self.execute(data);
        self.stats.execs += 1;
        if (ex.result != .ok) return self.recordFinding(data, ex);
        const novelty = self.virgin.check(&self.cov, true);
        self.countNovelty(novelty);
        if (novelty != .none and self.cfg.coverage_guided) try self.addEntry(data, ex.path_hash, depth);
    }

    fn countNovelty(self: *Fuzzer, n: coverage.NewCoverage) void {
        switch (n) {
            .none => {},
            .new_hits => self.stats.new_bucket_inputs += 1,
            .new_edges => self.stats.new_edge_inputs += 1,
        }
    }

    /// Adds `data` with the edges of the trace currently in `self.cov`.
    fn addEntry(self: *Fuzzer, data: []const u8, path_hash: u64, depth: u32) !void {
        const owned = try self.gpa.dupe(u8, data);
        errdefer self.gpa.free(owned);
        const edges = try self.collectEdges();
        errdefer self.gpa.free(edges);
        // From the append on, the entry belongs to the corpus: nothing may fail.
        try self.rated_edges.ensureUnusedCapacity(self.gpa, edges.len);
        const idx: u32 = @intCast(self.corpus.items.len);
        try self.corpus.append(self.gpa, .{
            .data = owned,
            .edges = edges,
            .path_hash = path_hash,
            .found_at = self.stats.execs,
            .depth = depth,
        });
        for (edges) |e| {
            const cur = self.top_rated[e];
            if (cur == NONE) {
                self.rated_edges.appendAssumeCapacity(e);
                self.top_rated[e] = idx;
                self.favored_dirty = true;
            } else if (owned.len < self.corpus.items[cur].data.len) {
                self.top_rated[e] = idx;
                self.favored_dirty = true;
            }
        }
    }

    fn collectEdges(self: *Fuzzer) ![]coverage.EdgeIndex {
        if (self.cov.touchedEdges()) |t| return self.gpa.dupe(coverage.EdgeIndex, t);
        var list: std.ArrayList(coverage.EdgeIndex) = .empty;
        errdefer list.deinit(self.gpa);
        for (self.cov.trace, 0..) |b, i| {
            if (b != 0) try list.append(self.gpa, @intCast(i));
        }
        return list.toOwnedSlice(self.gpa);
    }

    /// Greedy set cover: walk edges in discovery order and favour the
    /// top-rated entry of every edge not yet covered by a favoured entry.
    fn cull(self: *Fuzzer) void {
        if (!self.favored_dirty) return;
        self.favored_dirty = false;
        for (self.corpus.items) |*e| e.favored = false;
        @memset(self.covered_scratch, false);
        self.pending_favored = 0;
        for (self.rated_edges.items) |edge| {
            if (self.covered_scratch[edge]) continue;
            const e = &self.corpus.items[self.top_rated[edge]];
            if (!e.favored) {
                e.favored = true;
                if (e.times_fuzzed == 0) self.pending_favored += 1;
            }
            for (e.edges) |x| self.covered_scratch[x] = true;
        }
    }

    /// Round-robin over the corpus, skipping most non-favoured entries,
    /// and nearly everything else while favoured entries are still unfuzzed.
    fn nextEntry(self: *Fuzzer) usize {
        self.cull();
        const r = self.sched.random();
        const n = self.corpus.items.len;
        while (true) {
            const idx = self.cursor;
            self.cursor += 1;
            if (self.cursor >= n) {
                self.cursor = 0;
                self.stats.cycles += 1;
            }
            const e = self.corpus.items[idx];
            if (n == 1) return idx;
            if (self.pending_favored > 0) {
                if ((!e.favored or e.times_fuzzed > 0) and r.uintLessThan(u8, 100) < 99) continue;
            } else if (!e.favored and n > 4) {
                const skip: u8 = if (e.times_fuzzed == 0) 75 else 95;
                if (r.uintLessThan(u8, 100) < skip) continue;
            }
            return idx;
        }
    }

    /// Havoc rounds to spend on one entry.
    fn energy(self: *const Fuzzer, e: Entry) u32 {
        var p: u32 = 64;
        if (e.favored) p *= 2;
        if (e.times_fuzzed == 0) p *= 2;
        var total_edges: usize = 0;
        for (self.corpus.items) |c| total_edges += c.edges.len;
        const avg = total_edges / self.corpus.items.len;
        if (e.edges.len * 2 < avg) p /= 2 else if (e.edges.len * 2 > avg * 3) p *= 2;
        if (e.depth >= 4) p *= 2;
        return std.math.clamp(p, 16, 1024);
    }

    pub fn signatureOf(kind: FuzzResult, site: u32, path_hash: u64) u64 {
        var h = std.hash.Wyhash.init(0x51C);
        h.update(&.{@backingInt(kind)});
        h.update(std.mem.asBytes(&site));
        // Without a reported site, the classified path tells crashes apart.
        if (site == 0) h.update(std.mem.asBytes(&path_hash));
        return h.final();
    }

    fn recordFinding(self: *Fuzzer, data: []const u8, ex: Execution) !void {
        switch (ex.result) {
            .crash => self.stats.crashes += 1,
            .hang => self.stats.hangs += 1,
            .ok => unreachable,
        }
        const sig = signatureOf(ex.result, ex.site, ex.path_hash);
        const gop = try self.finding_index.getOrPut(self.gpa, sig);
        if (gop.found_existing) {
            const f = &self.findings.items[gop.value_ptr.*];
            f.hits += 1;
            if (data.len < f.input.len) {
                const smaller = try self.gpa.dupe(u8, data);
                self.gpa.free(f.input);
                f.input = smaller;
                f.minimized = false;
            }
            return;
        }
        errdefer _ = self.finding_index.remove(sig);
        const owned = try self.gpa.dupe(u8, data);
        errdefer self.gpa.free(owned);
        gop.value_ptr.* = self.findings.items.len;
        try self.findings.append(self.gpa, .{
            .kind = ex.result,
            .site = ex.site,
            .signature = sig,
            .path_hash = ex.path_hash,
            .input = owned,
            .hits = 1,
            .first_exec = self.stats.execs,
        });
    }

    const Oracle = struct {
        fuzzer: *Fuzzer,
        kind: FuzzResult,
        site: u32,
        path_hash: u64,

        pub fn reproduces(self: *Oracle, cand: []const u8) bool {
            const ex = self.fuzzer.execute(cand);
            self.fuzzer.stats.minimize_execs += 1;
            if (ex.result != self.kind or ex.site != self.site) return false;
            return self.site != 0 or ex.path_hash == self.path_hash;
        }
    };

    /// Minimizes `input` while it keeps reproducing the given kind and site
    /// (and, for site 0, the same classified path). Caller owns the result.
    pub fn minimizeInput(self: *Fuzzer, input: []const u8, kind: FuzzResult, site: u32, path_hash: u64, max_tests: usize) !minimize_mod.Result {
        var oracle = Oracle{ .fuzzer = self, .kind = kind, .site = site, .path_hash = path_hash };
        return minimize_mod.minimize(self.gpa, input, &oracle, max_tests);
    }

    /// Minimizes every finding in place. A finding whose test budget ran out is
    /// smaller but not marked `minimized`.
    pub fn minimizeFindings(self: *Fuzzer, max_tests: usize) !void {
        for (self.findings.items) |*f| {
            if (f.minimized) continue;
            const res = try self.minimizeInput(f.input, f.kind, f.site, f.path_hash, max_tests);
            self.gpa.free(f.input);
            f.input = res.data;
            f.minimized = res.complete;
        }
    }

    pub fn edgesSeen(self: *const Fuzzer) usize {
        return self.virgin.edges_seen;
    }

    pub fn favoredCount(self: *const Fuzzer) usize {
        var n: usize = 0;
        for (self.corpus.items) |e| n += @intFromBool(e.favored);
        return n;
    }

    pub fn findFinding(self: *const Fuzzer, kind: FuzzResult, site: u32) ?*const Finding {
        for (self.findings.items) |*f| {
            if (f.kind == kind and f.site == site) return f;
        }
        return null;
    }
};

const testing = std.testing;

test "coverage feedback solves the magic comparison that blind mutation does not" {
    const t = target_mod.find("magic").?;
    var guided = try Fuzzer.init(testing.allocator, t, .{ .seed = 1, .max_len = 32, .pages = 2, .stop_on_finding = true });
    defer guided.deinit();
    try guided.addSeed("AAAAAAAAAAAA");
    try guided.run(3_000_000);
    try testing.expect(guided.findFinding(.crash, 1) != null);
    try testing.expect(guided.stats.execs < 3_000_000); // stopped at the first finding

    var blind = try Fuzzer.init(testing.allocator, t, .{ .seed = 1, .max_len = 32, .pages = 2, .coverage_guided = false });
    defer blind.deinit();
    try blind.addSeed("AAAAAAAAAAAA");
    try blind.run(guided.stats.execs); // same budget the guided run needed
    try testing.expectEqual(@as(?*const Finding, null), blind.findFinding(.crash, 1));
    try testing.expectEqual(@as(usize, 1), blind.corpus.items.len);
    try testing.expect(guided.edgesSeen() > blind.edgesSeen());
}

test "dictionary tokens reach the magic value quickly" {
    const t = target_mod.find("magic").?;
    var f = try Fuzzer.init(testing.allocator, t, .{ .seed = 3, .max_len = 32, .pages = 2, .dict = t.tokens });
    defer f.deinit();
    try f.run(20_000);
    try testing.expect(f.findFinding(.crash, 1) != null);
    try testing.expect(f.havoc.applied[@backingInt(mutator.Op.dict_insert)] + f.havoc.applied[@backingInt(mutator.Op.dict_overwrite)] > 0);
}

test "runs are deterministic for a fixed seed" {
    const t = target_mod.find("tlv").?;
    var a = try Fuzzer.init(testing.allocator, t, .{ .seed = 42, .max_len = 64, .dict = t.tokens });
    defer a.deinit();
    var b = try Fuzzer.init(testing.allocator, t, .{ .seed = 42, .max_len = 64, .dict = t.tokens });
    defer b.deinit();
    try a.run(30_000);
    try b.run(30_000);
    try testing.expectEqual(a.stats, b.stats);
    try testing.expectEqual(a.corpus.items.len, b.corpus.items.len);
    for (a.corpus.items, b.corpus.items) |x, y| try testing.expectEqualSlices(u8, x.data, y.data);
    try testing.expectEqual(a.findings.items.len, b.findings.items.len);
    for (a.findings.items, b.findings.items) |x, y| {
        try testing.expectEqual(x.signature, y.signature);
        try testing.expectEqualSlices(u8, x.input, y.input);
    }
}

test "tlv crashes are deduplicated by site and minimized to a 1-minimal reproducer" {
    const t = target_mod.find("tlv").?;
    var f = try Fuzzer.init(testing.allocator, t, .{ .seed = 7, .max_len = 64, .dict = t.tokens });
    defer f.deinit();
    try f.addSeed("\x01\x02KY\x02\x04\x00\x00ab");
    try f.run(200_000);

    const overflow = f.findFinding(.crash, target_mod.TLV.SITE_RECORD_OVERFLOW) orelse return error.TestExpectedFinding;
    const div = f.findFinding(.crash, target_mod.TLV.SITE_DIV_ZERO) orelse return error.TestExpectedFinding;
    const loop = f.findFinding(.hang, target_mod.TLV.SITE_LOOP) orelse return error.TestExpectedFinding;
    // Many crashing executions, one finding per site.
    try testing.expect(f.stats.crashes > overflow.hits);
    try testing.expectEqual(@as(usize, 3), f.findings.items.len);
    try testing.expect(overflow.hits + div.hits == f.stats.crashes);
    try testing.expect(loop.hits == f.stats.hangs);

    try f.minimizeFindings(50_000);
    for (f.findings.items) |fd| {
        try testing.expect(fd.minimized);
        const ex = f.execute(fd.input);
        try testing.expectEqual(fd.kind, ex.result);
        try testing.expectEqual(fd.site, ex.site);
        // Removing any one byte loses the bug.
        var tmp: [64]u8 = undefined;
        for (0..fd.input.len) |i| {
            @memcpy(tmp[0..i], fd.input[0..i]);
            @memcpy(tmp[i .. fd.input.len - 1], fd.input[i + 1 ..]);
            const smaller = f.execute(tmp[0 .. fd.input.len - 1]);
            try testing.expect(!(smaller.result == fd.kind and smaller.site == fd.site));
        }
    }
    // Shortest possible reproducers for these bugs.
    try testing.expectEqual(@as(usize, 6), div.input.len); // tag, len, a(2), b(2)
    try testing.expectEqual(@as(usize, 4), loop.input.len); // tag, len, count(2)
    // Header record, then a record whose declared length (> 16) is exactly
    // the number of value bytes that follow.
    try testing.expect(std.mem.startsWith(u8, overflow.input, "\x01\x02KY\x03"));
    try testing.expect(overflow.input[5] > target_mod.TLV.RECORD_CAP);
    try testing.expectEqual(@as(usize, 6) + overflow.input[5], overflow.input.len);
}

test "audit mode keeps the sandbox exact under untracked writes" {
    const t = target_mod.find("scribble").?;
    var f = try Fuzzer.init(testing.allocator, t, .{ .seed = 9, .max_len = 64, .pages = 3, .audit = true });
    defer f.deinit();
    const baseline = try testing.allocator.alloc(u8, f.engine.work_memory.len);
    defer testing.allocator.free(baseline);
    var prng = std.Random.DefaultPrng.init(1);
    prng.random().bytes(baseline);
    f.engine.capture(baseline);

    try f.addSeed("\x00\x10\x00\xAA\x02\xff\x0f\x55");
    try f.run(5_000);
    try testing.expect(f.stats.untracked_pages_repaired > 0);
    try testing.expectEqualSlices(u8, baseline, f.engine.work_memory);
    try testing.expectEqual(@as(?usize, null), f.engine.firstDivergentPage());
}

test "favoured entries cover every edge seen" {
    const t = target_mod.find("tlv").?;
    var f = try Fuzzer.init(testing.allocator, t, .{ .seed = 5, .max_len = 48, .dict = t.tokens });
    defer f.deinit();
    try f.run(30_000);
    f.favored_dirty = true;
    f.cull();
    var covered = try testing.allocator.alloc(bool, coverage.MAP_SIZE);
    defer testing.allocator.free(covered);
    @memset(covered, false);
    for (f.corpus.items) |e| {
        if (!e.favored) continue;
        for (e.edges) |x| covered[x] = true;
    }
    for (f.rated_edges.items) |edge| try testing.expect(covered[edge]);
    try testing.expect(f.favoredCount() <= f.corpus.items.len);
    try testing.expect(f.favoredCount() > 0);
}

test "seeds that crash become findings, oversize seeds are truncated" {
    const t = target_mod.find("magic").?;
    var f = try Fuzzer.init(testing.allocator, t, .{ .seed = 1, .max_len = 8, .pages = 2 });
    defer f.deinit();
    try f.addSeed("KYAN1TE!");
    try f.addSeed("KYAN1TE!xxxxxxxxxxxxxxxxxxxx"); // truncated to the same crash
    try testing.expectEqual(@as(usize, 1), f.findings.items.len);
    try testing.expectEqual(@as(u64, 2), f.findings.items[0].hits);
    try testing.expectEqual(@as(usize, 8), f.findings.items[0].input.len);
    try testing.expectEqual(@as(usize, 0), f.corpus.items.len);
    try f.run(100);
    try testing.expect(f.corpus.items.len >= 1);
}

fn smallCampaign(gpa: std.mem.Allocator) !void {
    const t = target_mod.find("tlv").?;
    var f = try Fuzzer.init(gpa, t, .{ .seed = 7, .max_len = 48, .dict = t.tokens });
    defer f.deinit();
    try f.addSeed("\x01\x02KY\x02\x04\x00\x00ab");
    try f.addSeed("\x04\x04\x01\x20\x00\x00"); // crashes
    try f.run(150);
    try f.minimizeFindings(500);
}

test "a campaign returns every failed allocation and leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, smallCampaign, .{});
}

test "an unlimited budget does not overflow" {
    const t = target_mod.find("magic").?;
    var f = try Fuzzer.init(testing.allocator, t, .{ .seed = 1, .max_len = 32, .dict = t.tokens, .stop_on_finding = true });
    defer f.deinit();
    try f.addSeed("A");
    try f.run(std.math.maxInt(u64));
    try testing.expect(f.findFinding(.crash, 1) != null);
}

test "a target that crashes on the default seed starts from the empty input" {
    const S = struct {
        fn run(ctx: *target_mod.ExecContext, input: []const u8) FuzzResult {
            ctx.edge(1);
            if (input.len > 0) {
                ctx.edge(2);
                return ctx.crash(9);
            }
            ctx.edge(3);
            return .ok;
        }
    };
    const t = target_mod.Target{ .name = "x", .description = "", .run = S.run, .min_pages = 1, .tokens = &.{} };
    var f = try Fuzzer.init(testing.allocator, &t, .{ .seed = 1, .max_len = 8 });
    defer f.deinit();
    try f.run(50);
    try testing.expectEqual(@as(usize, 0), f.corpus.items[0].data.len);
    // The entry has the edges of the empty input, not those of the crash.
    _ = f.execute("");
    try testing.expectEqualSlices(coverage.EdgeIndex, f.cov.touchedEdges().?, f.corpus.items[0].edges);
    try testing.expectEqual(f.cov.pathHash(), f.corpus.items[0].path_hash);
}
