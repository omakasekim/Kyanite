//! Coverage-instrumented targets. A target receives an `ExecContext` that
//! gives it the snapshot sandbox, an edge-coverage recorder, a step budget
//! for hang detection, and a way to report a crash site.

const std = @import("std");
const snapshot = @import("snapshot.zig");
const coverage = @import("coverage.zig");

const PAGE_SIZE = snapshot.PAGE_SIZE;
pub const FuzzResult = snapshot.FuzzResult;

pub const ExecContext = struct {
    engine: *snapshot.SnapshotEngine,
    cov: *coverage.CoverageMap,
    /// Non-zero identifies where a crash or hang was raised.
    site: u32 = 0,
    steps: u32 = 0,
    step_limit: u32,

    /// Records control flow reaching location `loc`.
    pub inline fn edge(self: *ExecContext, loc: u32) void {
        self.cov.hit(loc);
    }

    /// Raw sandbox memory. Writes through this slice are not tracked and
    /// are only repaired by an audit rollback.
    pub fn memory(self: *ExecContext) []u8 {
        return self.engine.work_memory;
    }

    /// Tracked, bounds-checked write into the sandbox.
    pub fn write(self: *ExecContext, offset: usize, bytes: []const u8) error{OutOfBounds}!void {
        return self.engine.writeTracked(offset, bytes);
    }

    pub fn read(self: *ExecContext, offset: usize, len: usize) ?[]const u8 {
        const end = std.math.add(usize, offset, len) catch return null;
        if (end > self.engine.work_memory.len) return null;
        return self.engine.work_memory[offset..end];
    }

    pub fn crash(self: *ExecContext, site: u32) FuzzResult {
        self.site = site;
        return .crash;
    }

    /// Consumes one unit of the step budget. Returns false once the budget
    /// is exhausted, after which the target should return `hang`.
    pub inline fn step(self: *ExecContext) bool {
        self.steps += 1;
        return self.steps <= self.step_limit;
    }

    pub fn hang(self: *ExecContext, site: u32) FuzzResult {
        self.site = site;
        return .hang;
    }
};

pub const TargetFn = *const fn (ctx: *ExecContext, input: []const u8) FuzzResult;

pub const Target = struct {
    name: []const u8,
    description: []const u8,
    run: TargetFn,
    /// Minimum sandbox pages the target touches.
    min_pages: usize,
    /// Tokens that a dictionary for this target would contain.
    tokens: []const []const u8,
};

pub const builtin = [_]Target{
    .{
        .name = "magic",
        .description = "byte-by-byte comparison against an 8-byte magic value, crash on full match",
        .run = magicTarget,
        .min_pages = 2,
        .tokens = &.{"KYAN1TE!"},
    },
    .{
        .name = "tlv",
        .description = "type-length-value interpreter with a record overflow, a division by zero and an unbounded loop",
        .run = tlvTarget,
        .min_pages = 4,
        .tokens = &.{ "\x01\x02KY", "\x03", "\x04\x04", "\x05\x02" },
    },
    .{
        .name = "scribble",
        .description = "writes to the sandbox without dirty tracking, to exercise audit rollback",
        .run = scribbleTarget,
        .min_pages = 1,
        .tokens = &.{},
    },
};

pub fn find(name: []const u8) ?*const Target {
    for (&builtin) |*t| {
        if (std.mem.eql(u8, t.name, name)) return t;
    }
    return null;
}

pub const MAGIC = "KYAN1TE!";

/// Each matched byte of the magic value is a distinct edge, so coverage
/// feedback can climb the comparison one byte at a time.
fn magicTarget(ctx: *ExecContext, input: []const u8) FuzzResult {
    ctx.edge(0x100);
    var matched: usize = 0;
    while (matched < MAGIC.len and matched < input.len and input[matched] == MAGIC[matched]) {
        ctx.edge(0x200 + @as(u32, @intCast(matched)));
        matched += 1;
    }
    // Progress is recorded in page 1 through the tracked path.
    const progress = [_]u8{@intCast(matched)};
    ctx.write(PAGE_SIZE, &progress) catch unreachable;
    if (matched == MAGIC.len) return ctx.crash(1);
    return .ok;
}

pub const TLV = struct {
    pub const HEADER: u8 = 0x01;
    pub const STORE: u8 = 0x02;
    pub const RECORD: u8 = 0x03;
    pub const DIV: u8 = 0x04;
    pub const LOOP: u8 = 0x05;
    pub const RECORD_CAP: usize = 16;
    pub const SITE_RECORD_OVERFLOW: u32 = 3;
    pub const SITE_DIV_ZERO: u32 = 4;
    pub const SITE_LOOP: u32 = 5;
};

/// Records are `[tag u8][len u8][value; len]`. Page 0 holds interpreter
/// state, page 1 the fixed record slot, pages 2-3 the STORE arena.
fn tlvTarget(ctx: *ExecContext, input: []const u8) FuzzResult {
    ctx.edge(0x1000);
    var pos: usize = 0;
    var has_header = false;
    var records: u32 = 0;
    while (pos + 2 <= input.len) {
        const tag = input[pos];
        // Widen before arithmetic: `2 + len` must not wrap for 254 and 255.
        const len: usize = input[pos + 1];
        if (pos + 2 + len > input.len) {
            ctx.edge(0x1001);
            break;
        }
        const value = input[pos + 2 .. pos + 2 + len];
        pos += 2 + len;
        records += 1;
        switch (tag) {
            TLV.HEADER => {
                ctx.edge(0x1100);
                if (len == 2 and value[0] == 'K') {
                    ctx.edge(0x1101);
                    if (value[1] == 'Y') {
                        ctx.edge(0x1102);
                        has_header = true;
                        ctx.write(0, "KY") catch unreachable;
                    }
                }
            },
            TLV.STORE => {
                ctx.edge(0x1200);
                if (len < 3) continue;
                const off = std.mem.readInt(u16, value[0..2], .little);
                const data = value[2..];
                // The arena is two pages; out-of-arena stores are rejected.
                if (@as(usize, off) + data.len > 2 * PAGE_SIZE) {
                    ctx.edge(0x1201);
                    continue;
                }
                ctx.edge(if (off >= PAGE_SIZE) 0x1202 else 0x1203);
                ctx.write(2 * PAGE_SIZE + off, data) catch unreachable;
            },
            TLV.RECORD => {
                ctx.edge(0x1300);
                if (!has_header) {
                    ctx.edge(0x1301);
                    continue;
                }
                ctx.edge(0x1302);
                if (len > TLV.RECORD_CAP) return ctx.crash(TLV.SITE_RECORD_OVERFLOW);
                ctx.write(PAGE_SIZE, value) catch unreachable;
            },
            TLV.DIV => {
                ctx.edge(0x1400);
                if (len != 4) continue;
                ctx.edge(0x1401);
                const a = std.mem.readInt(u16, value[0..2], .little);
                const b = std.mem.readInt(u16, value[2..4], .little);
                if (b == 0) {
                    ctx.edge(0x1402);
                    if (a > 0x1000) return ctx.crash(TLV.SITE_DIV_ZERO);
                    continue;
                }
                const q: u16 = a / b;
                var out: [2]u8 = undefined;
                std.mem.writeInt(u16, &out, q, .little);
                ctx.write(8, &out) catch unreachable;
            },
            TLV.LOOP => {
                ctx.edge(0x1500);
                if (len != 2) continue;
                const count = std.mem.readInt(u16, value[0..2], .little);
                ctx.edge(if (count > 256) 0x1501 else 0x1502);
                var acc: u32 = 0;
                for (0..count) |i| {
                    if (!ctx.step()) return ctx.hang(TLV.SITE_LOOP);
                    acc +%= @intCast(i);
                }
                var out: [4]u8 = undefined;
                std.mem.writeInt(u32, &out, acc, .little);
                ctx.write(12, &out) catch unreachable;
            },
            else => ctx.edge(0x1600),
        }
    }
    // Bucketed record count gives feedback for longer valid inputs.
    ctx.edge(0x1700 + @as(u32, @min(records, 16)));
    return .ok;
}

/// Interprets the input as `[page u8][offset_lo u8][offset_hi u8][value u8]`
/// quads and stores each value straight into sandbox memory, bypassing the
/// dirty bitmap the way an uninstrumented target would.
fn scribbleTarget(ctx: *ExecContext, input: []const u8) FuzzResult {
    ctx.edge(0x3000);
    const mem = ctx.memory();
    const pages = mem.len / PAGE_SIZE;
    var i: usize = 0;
    while (i + 4 <= input.len) : (i += 4) {
        const page = input[i] % pages;
        const off = std.mem.readInt(u16, input[i + 1 ..][0..2], .little) % PAGE_SIZE;
        mem[page * PAGE_SIZE + off] = input[i + 3];
        ctx.edge(0x3100 + @as(u32, @intCast(page)));
    }
    return .ok;
}

fn runOnce(t: *const Target, input: []const u8) !struct { FuzzResult, u32 } {
    const gpa = std.testing.allocator;
    var engine = try snapshot.SnapshotEngine.init(gpa, 4);
    defer engine.deinit();
    var cov = try coverage.CoverageMap.init(gpa);
    defer cov.deinit(gpa);
    var ctx = ExecContext{ .engine = &engine, .cov = &cov, .step_limit = 4096 };
    const res = t.run(&ctx, input);
    engine.rollback();
    try std.testing.expectEqual(@as(?usize, null), engine.firstDivergentPage());
    return .{ res, ctx.site };
}

test "magic target crashes only on the full magic value" {
    const t = find("magic").?;
    try std.testing.expectEqual(FuzzResult.ok, (try runOnce(t, "KYAN1TE"))[0]);
    try std.testing.expectEqual(FuzzResult.ok, (try runOnce(t, ""))[0]);
    const hit = try runOnce(t, "KYAN1TE!trailing");
    try std.testing.expectEqual(FuzzResult.crash, hit[0]);
    try std.testing.expectEqual(@as(u32, 1), hit[1]);
}

test "tlv target reaches each bug at its own site" {
    const t = find("tlv").?;
    const overflow = "\x01\x02KY\x03\x11AAAAAAAAAAAAAAAAA";
    const r1 = try runOnce(t, overflow);
    try std.testing.expectEqual(FuzzResult.crash, r1[0]);
    try std.testing.expectEqual(TLV.SITE_RECORD_OVERFLOW, r1[1]);

    // Same record without a header is rejected, and exactly 16 bytes fits.
    try std.testing.expectEqual(FuzzResult.ok, (try runOnce(t, "\x03\x11AAAAAAAAAAAAAAAAA"))[0]);
    try std.testing.expectEqual(FuzzResult.ok, (try runOnce(t, "\x01\x02KY\x03\x10AAAAAAAAAAAAAAAA"))[0]);

    const div = try runOnce(t, "\x04\x04\x01\x20\x00\x00");
    try std.testing.expectEqual(FuzzResult.crash, div[0]);
    try std.testing.expectEqual(TLV.SITE_DIV_ZERO, div[1]);
    try std.testing.expectEqual(FuzzResult.ok, (try runOnce(t, "\x04\x04\x01\x00\x00\x00"))[0]);

    const loop = try runOnce(t, "\x05\x02\xff\xff");
    try std.testing.expectEqual(FuzzResult.hang, loop[0]);
    try std.testing.expectEqual(TLV.SITE_LOOP, loop[1]);
    try std.testing.expectEqual(FuzzResult.ok, (try runOnce(t, "\x05\x02\x00\x01"))[0]);
}

test "tlv target rejects hostile lengths and offsets" {
    const t = find("tlv").?;
    // Length past the end, store past the arena, truncated header.
    const cases = [_][]const u8{ "\x02\xff\x00", "\x02\x05\xff\x1f\x41\x42\x43", "\x01", "\x02\x03\xfe\x1f\x41" };
    for (cases) |c| try std.testing.expectEqual(FuzzResult.ok, (try runOnce(t, c))[0]);

    // Maximum-length records (255 bytes) for every tag, back to back.
    var long: [3 * 257]u8 = undefined;
    for (0..3) |k| {
        long[k * 257] = @intCast(k + 2);
        long[k * 257 + 1] = 0xFF;
        @memset(long[k * 257 + 2 .. (k + 1) * 257], 0x41);
    }
    _ = try runOnce(t, &long);
    _ = try runOnce(t, long[0 .. 257 + 200]); // second record truncated

    var prng = std.Random.DefaultPrng.init(11);
    var buf: [600]u8 = undefined;
    for (0..2000) |_| {
        const n = prng.random().uintLessThan(usize, buf.len);
        prng.random().bytes(buf[0..n]);
        _ = try runOnce(t, buf[0..n]);
    }
}
