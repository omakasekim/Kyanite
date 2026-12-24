const std = @import("std");
pub const snapshot = @import("snapshot.zig");
pub const mutator = @import("mutator.zig");
pub const coverage = @import("coverage.zig");
pub const target = @import("target.zig");
pub const minimize = @import("minimize.zig");
pub const corpus_dir = @import("corpus_dir.zig");
pub const fuzzer = @import("fuzzer.zig");

pub const version = "0.3.0";

const Io = std.Io;
const Writer = Io.Writer;

pub fn dummyTarget(mem: [*]u8, len: usize, input: []const u8) snapshot.FuzzResult {
    _ = len;
    if (input.len < 4) return .ok;

    // Simulate memory write to page 1
    const p1 = mem + snapshot.PAGE_SIZE;
    p1[0] = input[0];

    // Crash condition on magic trigger
    if (input[0] == 0xDE and input[1] == 0xAD and input[2] == 0xBE and input[3] == 0xEF) {
        return .crash;
    }
    return .ok;
}

const UsageError = error{Usage};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);

    var out_buf: [8192]u8 = undefined;
    var out_file = Io.File.stdout().writerStreaming(init.io, &out_buf);
    const out = &out_file.interface;

    const cmd: []const u8 = if (args.len > 1) args[1] else "help";
    const rest = args[@min(args.len, 2)..];

    const result = if (std.mem.eql(u8, cmd, "fuzz"))
        legacyFuzz(init, rest)
    else if (std.mem.eql(u8, cmd, "run"))
        cmdRun(init, rest, out)
    else if (std.mem.eql(u8, cmd, "bench"))
        cmdBench(init, rest, out)
    else if (std.mem.eql(u8, cmd, "replay"))
        cmdReplay(init, rest, out)
    else if (std.mem.eql(u8, cmd, "minimize"))
        cmdMinimize(init, rest, out)
    else if (std.mem.eql(u8, cmd, "targets"))
        cmdTargets(rest, out)
    else if (std.mem.eql(u8, cmd, "--version") or std.mem.eql(u8, cmd, "version")) blk: {
        break :blk out.print("kyanite {s}\n", .{version});
    } else blk: {
        if (std.mem.eql(u8, cmd, "--help") or std.mem.eql(u8, cmd, "-h") or std.mem.eql(u8, cmd, "help")) {
            break :blk out.print(usage_text, .{version});
        }
        std.debug.print("kyanite: unknown command '{s}'\n" ++ usage_text, .{ cmd, version });
        std.process.exit(2);
    };
    result catch |err| switch (err) {
        error.Usage => {
            out.flush() catch {};
            std.process.exit(2);
        },
        else => {
            out.flush() catch {};
            const cause = if (err == error.WriteFailed) out_file.err orelse err else err;
            std.debug.print("kyanite: {s}{s}\n", .{ if (err == error.WriteFailed) "cannot write the output: " else "", @errorName(cause) });
            std.process.exit(1);
        },
    };
    out.flush() catch {
        std.debug.print("kyanite: cannot write the output: {s}\n", .{@errorName(out_file.err orelse error.WriteFailed)});
        std.process.exit(1);
    };
}

const usage_text =
    \\Kyanite {s}: deterministic snapshot fuzzing harness with dirty-page rollback
    \\Usage:
    \\  kyanite fuzz [iterations]          rollback micro-benchmark (legacy)
    \\  kyanite run [options]              coverage-guided fuzzing campaign
    \\      --target NAME    built-in target (default tlv; see `kyanite targets`)
    \\      --iters N        executions to spend (default 100000)
    \\      --seed N         PRNG seed, decimal or 0x hex (default 0x4b59414e)
    \\      --max-len N      maximum input length (default 1024)
    \\      --pages N        sandbox pages (default 16, max 256)
    \\      --dict FILE      AFL-style dictionary file
    \\      --auto-dict      use the target's built-in tokens as dictionary
    \\      --corpus DIR     load seeds from DIR, save new entries to it
    \\      --crashes DIR    save crash and hang reproducers to DIR
    \\      --minimize       minimize every finding before reporting
    \\      --no-coverage    blind mutation of the seeds only (baseline)
    \\      --audit          verify every page after each rollback
    \\      --stop-on-crash  stop at the first crash or hang
    \\      --json           machine-readable output
    \\  kyanite bench [--iters N] [--pages N] [--dirty N] [--json]
    \\  kyanite replay --target NAME [--json] FILE...   (exit 1 if any input crashes or hangs)
    \\  kyanite minimize --target NAME [--out FILE] [--max-tests N] [--json] FILE
    \\  kyanite targets [--json]
    \\  kyanite --version
    \\
;

fn usage(comptime fmt: []const u8, a: anytype) UsageError {
    std.debug.print("kyanite: " ++ fmt ++ "\n", a);
    return error.Usage;
}

const ArgIter = struct {
    args: []const [:0]const u8,
    i: usize = 0,

    fn next(self: *ArgIter) ?[]const u8 {
        if (self.i >= self.args.len) return null;
        defer self.i += 1;
        return self.args[self.i];
    }

    fn value(self: *ArgIter, flag: []const u8) UsageError![]const u8 {
        return self.next() orelse usage("{s} needs a value", .{flag});
    }

    fn int(self: *ArgIter, comptime T: type, flag: []const u8) UsageError!T {
        const v = try self.value(flag);
        return parseIntAuto(T, v) catch usage("{s}: invalid number '{s}'", .{ flag, v });
    }
};

fn parseIntAuto(comptime T: type, s: []const u8) !T {
    if (std.mem.startsWith(u8, s, "0x") or std.mem.startsWith(u8, s, "0X")) return std.fmt.parseInt(T, s[2..], 16);
    return std.fmt.parseInt(T, s, 10);
}

fn findTarget(name: []const u8) UsageError!*const target.Target {
    return target.find(name) orelse usage("unknown target '{s}' (try `kyanite targets`)", .{name});
}

fn elapsedNs(t0: Io.Clock.Timestamp, t1: Io.Clock.Timestamp) u64 {
    const ns = t0.durationTo(t1).raw.nanoseconds;
    return if (ns <= 0) 0 else @intCast(ns);
}

fn perSecond(count: u64, ns: u64) f64 {
    if (ns == 0) return 0;
    return @as(f64, @floatFromInt(count)) * 1e9 / @as(f64, @floatFromInt(ns));
}

fn legacyFuzz(init: std.process.Init, rest: []const [:0]const u8) !void {
    const count_str: []const u8 = if (rest.len > 0) rest[0] else "100000";
    if (rest.len > 1) return usage("fuzz takes one number", .{});
    const count = std.fmt.parseInt(usize, count_str, 10) catch return usage("fuzz: invalid number '{s}'", .{count_str});

    std.debug.print("Kyanite: Starting snapshot fuzzing benchmark ({d} iterations)...\n", .{count});

    var engine = try snapshot.SnapshotEngine.init(init.arena.allocator(), 16);
    defer engine.deinit();

    var m = mutator.Mutator.init(0xC0FFEE);
    var input_buf = [_]u8{ 0, 0, 0, 0 };

    var crashes: usize = 0;
    const t0 = Io.Clock.Timestamp.now(init.io, .awake);

    for (0..count) |_| {
        _ = m.mutate(&input_buf);
        engine.markPageDirty(1);
        const res = engine.executeOnce(dummyTarget, &input_buf);
        if (res == .crash) {
            crashes += 1;
        }
    }

    const t1 = Io.Clock.Timestamp.now(init.io, .awake);
    const duration_ns = t0.durationTo(t1).raw.nanoseconds;
    const duration_ms = @as(f64, @floatFromInt(duration_ns)) / 1_000_000.0;
    const execs_per_sec = if (duration_ms > 0.0)
        (@as(f64, @floatFromInt(count)) / (duration_ms / 1000.0))
    else
        0.0;
    const avg_rollback_us = if (count > 0)
        (@as(f64, @floatFromInt(duration_ns)) / 1000.0) / @as(f64, @floatFromInt(count))
    else
        0.0;

    std.debug.print(
        \\Fuzzing Complete:
        \\  Total Executions: {d}
        \\  Crashes Detected: {d}
        \\  Elapsed Time:     {d:.2} ms
        \\  Throughput:       {d:.2} execs/sec
        \\  Avg Reset Time:   {d:.2} us/exec
        \\
    , .{ count, crashes, duration_ms, execs_per_sec, avg_rollback_us });
}

const RunOptions = struct {
    target_name: []const u8 = "tlv",
    iters: u64 = 100_000,
    cfg: fuzzer.Config = .{},
    dict_path: ?[]const u8 = null,
    auto_dict: bool = false,
    corpus: ?[]const u8 = null,
    crashes: ?[]const u8 = null,
    minimize: bool = false,
    json: bool = false,
};

fn parseRun(rest: []const [:0]const u8) UsageError!RunOptions {
    var o = RunOptions{};
    var it = ArgIter{ .args = rest };
    while (it.next()) |a| {
        if (std.mem.eql(u8, a, "--target")) {
            o.target_name = try it.value(a);
        } else if (std.mem.eql(u8, a, "--iters")) {
            o.iters = try it.int(u64, a);
        } else if (std.mem.eql(u8, a, "--seed")) {
            o.cfg.seed = try it.int(u64, a);
        } else if (std.mem.eql(u8, a, "--max-len")) {
            o.cfg.max_len = try it.int(usize, a);
            if (o.cfg.max_len == 0 or o.cfg.max_len > corpus_dir.MAX_FILE_SIZE) return usage("--max-len must be 1..{d}", .{corpus_dir.MAX_FILE_SIZE});
        } else if (std.mem.eql(u8, a, "--pages")) {
            o.cfg.pages = try it.int(usize, a);
            if (o.cfg.pages == 0 or o.cfg.pages > snapshot.MAX_PAGES) return usage("--pages must be 1..{d}", .{snapshot.MAX_PAGES});
        } else if (std.mem.eql(u8, a, "--dict")) {
            o.dict_path = try it.value(a);
        } else if (std.mem.eql(u8, a, "--auto-dict")) {
            o.auto_dict = true;
        } else if (std.mem.eql(u8, a, "--corpus")) {
            o.corpus = try it.value(a);
        } else if (std.mem.eql(u8, a, "--crashes")) {
            o.crashes = try it.value(a);
        } else if (std.mem.eql(u8, a, "--minimize")) {
            o.minimize = true;
        } else if (std.mem.eql(u8, a, "--no-coverage")) {
            o.cfg.coverage_guided = false;
        } else if (std.mem.eql(u8, a, "--audit")) {
            o.cfg.audit = true;
        } else if (std.mem.eql(u8, a, "--stop-on-crash")) {
            o.cfg.stop_on_finding = true;
        } else if (std.mem.eql(u8, a, "--json")) {
            o.json = true;
        } else {
            return usage("run: unknown option '{s}'", .{a});
        }
    }
    return o;
}

/// Writes findings and corpus entries to disk while a run is going, so that an
/// interrupted run keeps them. A finding has one file: when a smaller reproducer
/// turns up, the file this run wrote before is deleted.
const Saver = struct {
    io: Io,
    gpa: std.mem.Allocator,
    corpus: ?[]const u8,
    crashes: ?[]const u8,
    entries_done: usize = 0,
    corpus_written: usize = 0,
    findings: std.ArrayList(Saved) = .empty,
    /// The first error; nothing more is written after it.
    err: ?anyerror = null,

    const Saved = struct { len: usize, hash: u64, created: bool };

    fn notify(ctx: *anyopaque, f: *const fuzzer.Fuzzer) void {
        const self: *Saver = @ptrCast(@alignCast(ctx));
        self.save(f, false);
    }

    /// `final` also looks for reproducers that changed without getting shorter,
    /// which only minimization does.
    fn save(self: *Saver, f: *const fuzzer.Fuzzer, final: bool) void {
        if (self.err != null) return;
        self.saveAll(f, final) catch |e| {
            self.err = e;
        };
    }

    fn saveAll(self: *Saver, f: *const fuzzer.Fuzzer, final: bool) !void {
        if (self.crashes) |dir| {
            for (f.findings.items, 0..) |fd, i| {
                const known = i < self.findings.items.len;
                if (known and !final and self.findings.items[i].len == fd.input.len) continue;
                const hash = corpus_dir.contentHash(fd.input);
                if (known and self.findings.items[i].hash == hash) continue;
                if (!known) try self.findings.ensureUnusedCapacity(self.gpa, 1);
                var buf: [32]u8 = undefined;
                const prefix = try std.fmt.bufPrint(&buf, "{s}-s{d}-", .{ @tagName(fd.kind), fd.site });
                const now = Saved{ .len = fd.input.len, .hash = hash, .created = try corpus_dir.save(self.io, dir, prefix, fd.input) };
                if (!known) {
                    self.findings.appendAssumeCapacity(now);
                    continue;
                }
                const old = self.findings.items[i];
                self.findings.items[i] = now;
                if (old.created) corpus_dir.remove(self.io, dir, prefix, old.hash) catch |e| switch (e) {
                    error.FileNotFound => {},
                    else => return e,
                };
            }
        }
        if (self.corpus) |dir| {
            while (self.entries_done < f.corpus.items.len) : (self.entries_done += 1) {
                self.corpus_written += @intFromBool(try corpus_dir.save(self.io, dir, "id-", f.corpus.items[self.entries_done].data));
            }
        }
    }

    fn findingsWritten(self: *const Saver) usize {
        var n: usize = 0;
        for (self.findings.items) |x| n += @intFromBool(x.created);
        return n;
    }
};

fn cmdRun(init: std.process.Init, rest: []const [:0]const u8, out: *Writer) !void {
    const gpa = init.gpa;
    const io = init.io;
    var o = try parseRun(rest);
    const t = try findTarget(o.target_name);

    var tokens: std.ArrayList([]const u8) = .empty;
    defer tokens.deinit(gpa);
    var file_tokens: [][]u8 = &.{};
    defer {
        mutator.freeDictionary(gpa, file_tokens);
        gpa.free(file_tokens);
    }
    if (o.dict_path) |p| {
        const text = try Io.Dir.cwd().readFileAlloc(io, p, gpa, .limited(1 << 20));
        defer gpa.free(text);
        file_tokens = mutator.parseDictionary(gpa, text) catch |err| return usage("--dict {s}: {s}", .{ p, @errorName(err) });
        for (file_tokens) |tok| try tokens.append(gpa, tok);
    }
    if (o.auto_dict) try tokens.appendSlice(gpa, t.tokens);
    o.cfg.dict = tokens.items;

    var saver = Saver{ .io = io, .gpa = gpa, .corpus = o.corpus, .crashes = o.crashes };
    defer saver.findings.deinit(gpa);
    o.cfg.observer = .{ .ctx = &saver, .notify = Saver.notify };
    // Before the run: a bad directory must not cost its results.
    if (o.crashes) |dir| try corpus_dir.ensureDir(io, dir);

    var f = try fuzzer.Fuzzer.init(gpa, t, o.cfg);
    defer f.deinit();

    var seeds_loaded: usize = 0;
    var seeds_skipped: usize = 0;
    if (o.corpus) |dir| {
        try corpus_dir.ensureDir(io, dir);
        var loaded = try corpus_dir.load(io, gpa, dir);
        defer loaded.deinit(gpa);
        for (loaded.inputs) |seed| try f.addSeed(seed);
        seeds_loaded = loaded.inputs.len;
        seeds_skipped = loaded.skipped;
    }

    const t0 = Io.Clock.Timestamp.now(io, .awake);
    try f.run(o.iters);
    const t1 = Io.Clock.Timestamp.now(io, .awake);
    const ns = elapsedNs(t0, t1);
    if (o.minimize) try f.minimizeFindings(100_000);

    saver.save(&f, true);
    const corpus_written = saver.corpus_written;
    const crashes_written = saver.findingsWritten();

    try reportRun(&f, &o, t, ns, seeds_loaded, seeds_skipped, corpus_written, crashes_written, out);
    if (saver.err) |e| {
        try out.flush();
        std.debug.print("kyanite: the corpus or findings could not be saved completely\n", .{});
        return e;
    }
}

fn reportRun(f: *const fuzzer.Fuzzer, o: *const RunOptions, t: *const target.Target, ns: u64, seeds_loaded: usize, seeds_skipped: usize, corpus_written: usize, crashes_written: usize, out: *Writer) !void {
    const s = f.stats;
    if (o.json) {
        try out.print("{{\"version\":\"{s}\",\"target\":", .{version});
        try writeJsonString(out, t.name);
        try out.print(",\"seed\":{d},\"coverage_guided\":{},\"audit\":{},\"execs\":{d},\"elapsed_ns\":{d},\"execs_per_sec\":{d:.1}", .{ o.cfg.seed, o.cfg.coverage_guided, o.cfg.audit, s.execs, ns, perSecond(s.execs, ns) });
        try out.print(",\"edges\":{d},\"corpus\":{d},\"favored\":{d},\"cycles\":{d},\"new_edge_inputs\":{d},\"new_bucket_inputs\":{d}", .{ f.edgesSeen(), f.corpus.items.len, f.favoredCount(), s.cycles, s.new_edge_inputs, s.new_bucket_inputs });
        try out.print(",\"crashes\":{d},\"hangs\":{d},\"unique_findings\":{d},\"page_restores\":{d},\"untracked_pages_repaired\":{d},\"minimize_execs\":{d}", .{ s.crashes, s.hangs, f.findings.items.len, s.page_restores, s.untracked_pages_repaired, s.minimize_execs });
        try out.print(",\"dict_tokens\":{d},\"seeds_loaded\":{d},\"seeds_skipped\":{d},\"corpus_written\":{d},\"findings_written\":{d}", .{ o.cfg.dict.len, seeds_loaded, seeds_skipped, corpus_written, crashes_written });
        try out.writeAll(",\"mutations\":{");
        for (f.havoc.applied, 0..) |n, i| {
            if (i != 0) try out.writeByte(',');
            try out.print("\"{s}\":{d}", .{ @tagName(@as(mutator.Op, @fromBackingInt(@intCast(i)))), n });
        }
        try out.writeAll("},\"findings\":[");
        for (f.findings.items, 0..) |fd, i| {
            if (i != 0) try out.writeByte(',');
            try out.print("{{\"kind\":\"{s}\",\"site\":{d},\"signature\":\"{x:0>16}\",\"hits\":{d},\"first_exec\":{d},\"minimized\":{},\"len\":{d},\"input_hex\":\"{x}\"}}", .{ @tagName(fd.kind), fd.site, fd.signature, fd.hits, fd.first_exec, fd.minimized, fd.input.len, fd.input });
        }
        try out.writeAll("]}\n");
        return;
    }

    try out.print(
        \\Kyanite {s}: target {s}, seed 0x{x}{s}{s}
        \\  executions        {d} in {d:.1} ms ({d:.0} execs/sec)
        \\  edges             {d}
        \\  corpus            {d} entries, {d} favoured, {d} cycles
        \\  crashes / hangs   {d} / {d} ({d} unique)
        \\  page restores     {d}
        \\
    , .{
        version,                                      t.name,                             o.cfg.seed,
        if (o.cfg.coverage_guided) "" else ", blind", if (o.cfg.audit) ", audit" else "", s.execs,
        @as(f64, @floatFromInt(ns)) / 1e6,            perSecond(s.execs, ns),             f.edgesSeen(),
        f.corpus.items.len,                           f.favoredCount(),                   s.cycles,
        s.crashes,                                    s.hangs,                            f.findings.items.len,
        s.page_restores,
    });
    if (o.cfg.audit) try out.print("  untracked pages   {d} repaired by audit\n", .{s.untracked_pages_repaired});
    if (o.corpus != null) try out.print("  corpus dir        {d} seeds loaded, {d} skipped, {d} new files\n", .{ seeds_loaded, seeds_skipped, corpus_written });
    if (o.crashes != null) try out.print("  findings dir      {d} new files\n", .{crashes_written});
    for (f.findings.items) |fd| {
        try out.print("  {s} site {d}: {d} hits, first at exec {d}, {d}-byte reproducer{s}: {x}\n", .{
            @tagName(fd.kind), fd.site, fd.hits, fd.first_exec, fd.input.len, if (fd.minimized) " (minimized)" else "", fd.input,
        });
    }
}

fn cmdBench(init: std.process.Init, rest: []const [:0]const u8, out: *Writer) !void {
    const gpa = init.gpa;
    const io = init.io;
    var iters: u64 = 1_000_000;
    var pages: usize = 16;
    var dirty: usize = 1;
    var json = false;
    var it = ArgIter{ .args = rest };
    while (it.next()) |a| {
        if (std.mem.eql(u8, a, "--iters")) {
            iters = try it.int(u64, a);
        } else if (std.mem.eql(u8, a, "--pages")) {
            pages = try it.int(usize, a);
        } else if (std.mem.eql(u8, a, "--dirty")) {
            dirty = try it.int(usize, a);
        } else if (std.mem.eql(u8, a, "--json")) {
            json = true;
        } else return usage("bench: unknown option '{s}'", .{a});
    }
    if (pages == 0 or pages > snapshot.MAX_PAGES) return usage("--pages must be 1..{d}", .{snapshot.MAX_PAGES});
    if (dirty > pages) return usage("--dirty must not exceed --pages", .{});
    if (iters == 0) return usage("--iters must be positive", .{});

    var engine = try snapshot.SnapshotEngine.init(gpa, pages);
    defer engine.deinit();

    // 1. Tracked writes to `dirty` pages followed by a dirty-page rollback.
    var t0 = Io.Clock.Timestamp.now(io, .awake);
    for (0..iters) |i| {
        const b = [_]u8{@truncate(i)};
        for (0..dirty) |p| engine.writeTracked(p * snapshot.PAGE_SIZE + (i % snapshot.PAGE_SIZE), &b) catch unreachable;
        engine.rollback();
    }
    var t1 = Io.Clock.Timestamp.now(io, .awake);
    const rollback_ns = elapsedNs(t0, t1);
    const rollback_ok = engine.firstDivergentPage() == null;

    // 2. The same with a full audit of every page after each rollback.
    const audit_iters = @max(iters / 10, 1);
    t0 = Io.Clock.Timestamp.now(io, .awake);
    for (0..audit_iters) |i| {
        const b = [_]u8{@truncate(i)};
        for (0..dirty) |p| engine.writeTracked(p * snapshot.PAGE_SIZE + (i % snapshot.PAGE_SIZE), &b) catch unreachable;
        _ = engine.auditRollback();
    }
    t1 = Io.Clock.Timestamp.now(io, .awake);
    const audit_ns = elapsedNs(t0, t1);

    // 3. The complete coverage-guided loop on the tlv target.
    const t = target.find("tlv").?;
    const fuzz_iters = @max(iters / 10, 1);
    var f = try fuzzer.Fuzzer.init(gpa, t, .{ .pages = @max(pages, t.min_pages), .max_len = 256, .dict = t.tokens });
    defer f.deinit();
    t0 = Io.Clock.Timestamp.now(io, .awake);
    try f.run(fuzz_iters);
    t1 = Io.Clock.Timestamp.now(io, .awake);
    const fuzz_ns = elapsedNs(t0, t1);

    if (json) {
        try out.print(
            "{{\"version\":\"{s}\",\"pages\":{d},\"dirty_pages\":{d},\"rollback\":{{\"iters\":{d},\"elapsed_ns\":{d},\"per_sec\":{d:.1},\"ns_per_op\":{d:.2},\"exact\":{}}},\"audit_rollback\":{{\"iters\":{d},\"elapsed_ns\":{d},\"per_sec\":{d:.1},\"ns_per_op\":{d:.2}}},\"fuzz_loop\":{{\"target\":\"tlv\",\"execs\":{d},\"elapsed_ns\":{d},\"execs_per_sec\":{d:.1},\"edges\":{d},\"corpus\":{d}}}}}\n",
            .{
                version,                   pages,                            dirty,
                iters,                     rollback_ns,                      perSecond(iters, rollback_ns),
                nsPer(rollback_ns, iters), rollback_ok,                      audit_iters,
                audit_ns,                  perSecond(audit_iters, audit_ns), nsPer(audit_ns, audit_iters),
                f.stats.execs,             fuzz_ns,                          perSecond(f.stats.execs, fuzz_ns),
                f.edgesSeen(),             f.corpus.items.len,
            },
        );
        return;
    }
    try out.print(
        \\Kyanite {s} benchmark ({d} pages, {d} dirty per iteration)
        \\  rollback          {d} iters  {d:.0}/sec  {d:.1} ns/op  exact={}
        \\  audit rollback    {d} iters  {d:.0}/sec  {d:.1} ns/op
        \\  fuzz loop (tlv)   {d} execs  {d:.0} execs/sec  {d} edges  {d} corpus entries
        \\
    , .{
        version,                      pages,                         dirty,
        iters,                        perSecond(iters, rollback_ns), nsPer(rollback_ns, iters),
        rollback_ok,                  audit_iters,                   perSecond(audit_iters, audit_ns),
        nsPer(audit_ns, audit_iters), f.stats.execs,                 perSecond(f.stats.execs, fuzz_ns),
        f.edgesSeen(),                f.corpus.items.len,
    });
}

fn nsPer(ns: u64, n: u64) f64 {
    if (n == 0) return 0;
    return @as(f64, @floatFromInt(ns)) / @as(f64, @floatFromInt(n));
}

fn readInput(init: std.process.Init, path: []const u8) ![]u8 {
    return Io.Dir.cwd().readFileAlloc(init.io, path, init.gpa, .limited(corpus_dir.MAX_FILE_SIZE + 1)) catch |err| switch (err) {
        error.StreamTooLong => usage("{s}: larger than {d} bytes", .{ path, corpus_dir.MAX_FILE_SIZE }),
        else => err,
    };
}

fn cmdReplay(init: std.process.Init, rest: []const [:0]const u8, out: *Writer) !void {
    const gpa = init.gpa;
    var target_name: ?[]const u8 = null;
    var json = false;
    var files: std.ArrayList([]const u8) = .empty;
    defer files.deinit(gpa);
    var it = ArgIter{ .args = rest };
    while (it.next()) |a| {
        if (std.mem.eql(u8, a, "--target")) {
            target_name = try it.value(a);
        } else if (std.mem.eql(u8, a, "--json")) {
            json = true;
        } else if (std.mem.startsWith(u8, a, "--")) {
            return usage("replay: unknown option '{s}'", .{a});
        } else try files.append(gpa, a);
    }
    const t = try findTarget(target_name orelse return usage("replay needs --target", .{}));
    if (files.items.len == 0) return usage("replay needs at least one input file", .{});

    var f = try fuzzer.Fuzzer.init(gpa, t, .{ .max_len = corpus_dir.MAX_FILE_SIZE });
    defer f.deinit();
    if (json) try out.writeAll("[");
    var failures: usize = 0;
    for (files.items, 0..) |path, i| {
        const data = try readInput(init, path);
        defer gpa.free(data);
        const ex = f.execute(data);
        failures += @intFromBool(ex.result != .ok);
        if (json) {
            if (i != 0) try out.writeByte(',');
            try out.writeAll("{\"file\":");
            try writeJsonString(out, path);
            try out.print(",\"len\":{d},\"result\":\"{s}\",\"site\":{d},\"edges\":{d},\"path_hash\":\"{x:0>16}\"}}", .{ data.len, @tagName(ex.result), ex.site, f.cov.countEdges(), ex.path_hash });
        } else {
            try out.print("{s}: {s} site {d}, {d} bytes, {d} edges, path {x:0>16}\n", .{ path, @tagName(ex.result), ex.site, data.len, f.cov.countEdges(), ex.path_hash });
        }
    }
    if (json) try out.writeAll("]\n");
    // A non-zero status lets scripts use replay as a regression check.
    if (failures > 0) {
        try out.flush();
        std.process.exit(1);
    }
}

fn cmdMinimize(init: std.process.Init, rest: []const [:0]const u8, out: *Writer) !void {
    const gpa = init.gpa;
    var target_name: ?[]const u8 = null;
    var out_path: ?[]const u8 = null;
    var input_path: ?[]const u8 = null;
    var max_tests: usize = 100_000;
    var json = false;
    var it = ArgIter{ .args = rest };
    while (it.next()) |a| {
        if (std.mem.eql(u8, a, "--target")) {
            target_name = try it.value(a);
        } else if (std.mem.eql(u8, a, "--out")) {
            out_path = try it.value(a);
        } else if (std.mem.eql(u8, a, "--max-tests")) {
            max_tests = try it.int(usize, a);
        } else if (std.mem.eql(u8, a, "--json")) {
            json = true;
        } else if (std.mem.startsWith(u8, a, "--")) {
            return usage("minimize: unknown option '{s}'", .{a});
        } else if (input_path == null) {
            input_path = a;
        } else return usage("minimize takes one input file", .{});
    }
    const t = try findTarget(target_name orelse return usage("minimize needs --target", .{}));
    const path = input_path orelse return usage("minimize needs an input file", .{});

    const data = try readInput(init, path);
    defer gpa.free(data);
    var f = try fuzzer.Fuzzer.init(gpa, t, .{ .max_len = corpus_dir.MAX_FILE_SIZE });
    defer f.deinit();
    const ex = f.execute(data);
    if (ex.result == .ok) {
        std.debug.print("kyanite: {s} does not crash or hang the {s} target; nothing to minimize\n", .{ path, t.name });
        return error.Usage;
    }
    const res = try f.minimizeInput(data, ex.result, ex.site, ex.path_hash, max_tests);
    defer gpa.free(res.data);

    const dest = out_path orelse try std.fmt.allocPrint(init.arena.allocator(), "{s}.min", .{path});
    try Io.Dir.cwd().writeFile(init.io, .{ .sub_path = dest, .data = res.data });

    if (json) {
        try out.print("{{\"result\":\"{s}\",\"site\":{d},\"original_len\":{d},\"minimized_len\":{d},\"tests\":{d},\"complete\":{},\"out\":", .{ @tagName(ex.result), ex.site, data.len, res.data.len, res.tests, res.complete });
        try writeJsonString(out, dest);
        try out.print(",\"input_hex\":\"{x}\"}}\n", .{res.data});
    } else {
        try out.print("{s} site {d}: {d} -> {d} bytes in {d} executions, written to {s}\n  {x}\n", .{ @tagName(ex.result), ex.site, data.len, res.data.len, res.tests, dest, res.data });
        if (!res.complete) try out.writeAll("  stopped at --max-tests: a smaller input may exist\n");
    }
}

fn cmdTargets(rest: []const [:0]const u8, out: *Writer) !void {
    var json = false;
    for (rest) |a| {
        if (std.mem.eql(u8, a, "--json")) json = true else return usage("targets: unknown option '{s}'", .{a});
    }
    if (json) try out.writeAll("[");
    for (&target.builtin, 0..) |*t, i| {
        if (json) {
            if (i != 0) try out.writeByte(',');
            try out.writeAll("{\"name\":");
            try writeJsonString(out, t.name);
            try out.writeAll(",\"description\":");
            try writeJsonString(out, t.description);
            try out.print(",\"min_pages\":{d},\"tokens\":{d}}}", .{ t.min_pages, t.tokens.len });
        } else {
            try out.print("  {s: <10} {s}\n", .{ t.name, t.description });
        }
    }
    if (json) try out.writeAll("]\n");
}

/// Writes `s` as a JSON string literal, escaping quotes, backslashes and
/// control characters. Bytes that are not valid UTF-8 are emitted as \u00XX.
pub fn writeJsonString(w: *Writer, s: []const u8) !void {
    try w.writeByte('"');
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            0...8, 11, 12, 14...0x1f, 0x7f => try w.print("\\u{x:0>4}", .{c}),
            0x20...0x21, 0x23...0x5b, 0x5d...0x7e => try w.writeByte(c),
            0x80...0xff => {
                const n = std.unicode.utf8ByteSequenceLength(c) catch 0;
                if (n != 0 and i + n <= s.len and std.unicode.utf8ValidateSlice(s[i .. i + n])) {
                    try w.writeAll(s[i .. i + n]);
                    i += n;
                    continue;
                }
                try w.print("\\u{x:0>4}", .{c});
            },
        }
        i += 1;
    }
    try w.writeByte('"');
}

test "json strings escape hostile bytes and stay parseable" {
    var buf: [256]u8 = undefined;
    var w = Writer.fixed(&buf);
    try writeJsonString(&w, "a\"b\\c\n\x01\x7f\xff\xc3\xa9");
    const written = w.buffered();
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\\n\\u0001\\u007f\\u00ffé\"", written);
    const parsed = try std.json.parseFromSlice([]const u8, std.testing.allocator, written, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("a\"b\\c\n\x01\x7f\xc3\xbf\xc3\xa9", parsed.value);
}

test "integer arguments accept decimal and hex" {
    try std.testing.expectEqual(@as(u64, 255), try parseIntAuto(u64, "0xff"));
    try std.testing.expectEqual(@as(u64, 42), try parseIntAuto(u64, "42"));
    try std.testing.expectError(error.InvalidCharacter, parseIntAuto(u64, "4x2"));
}

test "library usage shown in the README" {
    const kyanite = @import("main.zig");
    const gpa = std.testing.allocator;
    var f = try kyanite.fuzzer.Fuzzer.init(gpa, kyanite.target.find("tlv").?, .{ .seed = 1 });
    defer f.deinit();
    try f.addSeed("\x01\x02KY");
    try f.run(100_000);
    try f.minimizeFindings(100_000);
    try std.testing.expect(f.findings.items.len > 0);
    for (f.findings.items) |fd| try std.testing.expect(fd.minimized);
}

test "findings and corpus are saved during the run, one file per finding" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    const corpus = try std.fmt.allocPrint(gpa, "{s}/corpus", .{dir});
    defer gpa.free(corpus);
    const crashes = try std.fmt.allocPrint(gpa, "{s}/crashes", .{dir});
    defer gpa.free(crashes);
    try corpus_dir.ensureDir(io, corpus);
    try corpus_dir.ensureDir(io, crashes);

    var saver = Saver{ .io = io, .gpa = gpa, .corpus = corpus, .crashes = crashes };
    defer saver.findings.deinit(gpa);
    const t = target.find("tlv").?;
    var f = try fuzzer.Fuzzer.init(gpa, t, .{ .seed = 7, .max_len = 64, .dict = t.tokens, .observer = .{ .ctx = &saver, .notify = Saver.notify } });
    defer f.deinit();
    try f.run(20_000);
    try std.testing.expectEqual(@as(?anyerror, null), saver.err);
    for (0..2) |round| {
        // Round 0: what the observer left on disk. Round 1: after minimizing.
        if (round == 1) {
            try f.minimizeFindings(100_000);
            saver.save(&f, true);
        }
        var saved = try corpus_dir.load(io, gpa, crashes);
        defer saved.deinit(gpa);
        try std.testing.expect(f.findings.items.len > 0);
        try std.testing.expectEqual(f.findings.items.len, saved.inputs.len);
        for (f.findings.items) |fd| {
            var hit = false;
            for (saved.inputs) |d| hit = hit or std.mem.eql(u8, d, fd.input);
            try std.testing.expect(hit);
        }
    }
    var entries = try corpus_dir.load(io, gpa, corpus);
    defer entries.deinit(gpa);
    try std.testing.expectEqual(saver.corpus_written, entries.inputs.len);
    try std.testing.expect(entries.inputs.len > 10);
}

test "legacy dummy target behaves as before" {
    var engine = try snapshot.SnapshotEngine.init(std.testing.allocator, 16);
    defer engine.deinit();
    engine.markPageDirty(1);
    try std.testing.expectEqual(snapshot.FuzzResult.crash, engine.executeOnce(dummyTarget, &.{ 0xDE, 0xAD, 0xBE, 0xEF }));
    engine.markPageDirty(1);
    try std.testing.expectEqual(snapshot.FuzzResult.ok, engine.executeOnce(dummyTarget, &.{ 0xDE, 0xAD, 0xBE, 0x00 }));
    try std.testing.expectEqual(@as(?usize, null), engine.firstDivergentPage());
}

test {
    _ = @import("snapshot.zig");
    _ = @import("mutator.zig");
    _ = @import("coverage.zig");
    _ = @import("target.zig");
    _ = @import("minimize.zig");
    _ = @import("corpus_dir.zig");
    _ = @import("fuzzer.zig");
}
