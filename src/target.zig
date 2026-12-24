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
        self.steps +|= 1;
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
    .{
        .name = "auth_state",
        .description = "toy login handshake with planted bugs: empty auth plus a long name is let in, names are cut at 63 bytes, a second name replaces the first",
        .run = authStateTarget,
        .min_pages = 2,
        .tokens = &.{ "\x01\x05alice", "\x02\x00", "\x03\x04OKAY", "\x04\x00" },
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

pub const AUTH_STATE = struct {
    pub const OP_USER: u8 = 0x01;
    pub const OP_EMPTY_AUTH: u8 = 0x02;
    pub const OP_PROOF: u8 = 0x03;
    pub const OP_COMMIT: u8 = 0x04;
    pub const MAX_USER_LEN: usize = 63;

    pub const SITE_ALLOW_WITHOUT_PROOF: u32 = 101;
    pub const SITE_TRUNCATED_PRINCIPAL: u32 = 102;
    pub const SITE_DUPLICATE_PRINCIPAL: u32 = 103;
};

/// A toy login handshake with three planted bugs, for exercising the fuzzer on
/// stateful input. It is not a real daemon and compares no implementations.
/// Input is framed as `[op u8][len u8][body; len]`; the session state lives in
/// the sandbox. Reaching ALLOW while breaking one of these rules is a crash:
///   1. Explicit proof_verified == true (never granted on empty/key-only auth).
///   2. Principal length <= 63 bytes (no silent truncation before session bind).
///   3. No duplicate/overwritten principal claim within a single handshake.
fn authStateTarget(ctx: *ExecContext, input: []const u8) FuzzResult {
    ctx.edge(0x4000);
    var pos: usize = 0;
    var has_user = false;
    var user_len: usize = 0;
    var saw_empty_auth = false;
    var proof_verified = false;
    var duplicate_user = false;
    var oversized_user = false;

    while (pos + 2 <= input.len) {
        if (!ctx.step()) return ctx.hang(0x4001);
        const op = input[pos];
        const len: usize = input[pos + 1];
        if (pos + 2 + len > input.len) {
            ctx.edge(0x4002);
            break;
        }
        const body = input[pos + 2 .. pos + 2 + len];
        pos += 2 + len;

        switch (op) {
            AUTH_STATE.OP_USER => {
                ctx.edge(0x4010);
                if (has_user) {
                    ctx.edge(0x4011);
                    duplicate_user = true;
                }
                if (body.len > AUTH_STATE.MAX_USER_LEN) {
                    ctx.edge(0x4012);
                    oversized_user = true;
                }
                if (body.len > 0) {
                    has_user = true;
                    user_len = body.len;
                    const stored = @min(body.len, AUTH_STATE.MAX_USER_LEN);
                    ctx.write(0, body[0..stored]) catch return .ok;
                }
            },
            AUTH_STATE.OP_EMPTY_AUTH => {
                ctx.edge(0x4020);
                saw_empty_auth = true;
            },
            AUTH_STATE.OP_PROOF => {
                ctx.edge(0x4030);
                if (body.len >= 4 and std.mem.eql(u8, body[0..4], "OKAY")) {
                    ctx.edge(0x4031);
                    proof_verified = true;
                }
            },
            AUTH_STATE.OP_COMMIT => {
                ctx.edge(0x4040);
                // Planted bug: empty auth with an oversized name falls through to ALLOW.
                const impl_allow = proof_verified or (saw_empty_auth and user_len > AUTH_STATE.MAX_USER_LEN);
                if (!impl_allow) {
                    ctx.edge(0x4041);
                    return .ok;
                }
                ctx.edge(0x4042);
                const state_byte = [_]u8{1};
                ctx.write(PAGE_SIZE, &state_byte) catch return .ok;

                if (!proof_verified) {
                    ctx.edge(0x4043);
                    return ctx.crash(AUTH_STATE.SITE_ALLOW_WITHOUT_PROOF);
                }
                if (oversized_user) {
                    ctx.edge(0x4044);
                    return ctx.crash(AUTH_STATE.SITE_TRUNCATED_PRINCIPAL);
                }
                if (duplicate_user) {
                    ctx.edge(0x4045);
                    return ctx.crash(AUTH_STATE.SITE_DUPLICATE_PRINCIPAL);
                }
                return .ok;
            },
            else => {
                ctx.edge(0x4050);
            },
        }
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

test "auth_state target crashes on each planted bug and on nothing else" {
    const t = find("auth_state").?;

    // Valid handshake with explicit proof and <= 63-byte principal succeeds.
    const valid = "\x01\x05alice\x03\x04OKAY\x04\x00";
    try std.testing.expectEqual(FuzzResult.ok, (try runOnce(t, valid))[0]);

    // Empty-auth with short user does not fall through.
    const short_empty = "\x01\x05alice\x02\x00\x04\x00";
    try std.testing.expectEqual(FuzzResult.ok, (try runOnce(t, short_empty))[0]);

    // Empty-auth + oversized principal (>63 bytes) silently grants session -> caught.
    var fallthrough: [2 + 64 + 4]u8 = undefined;
    fallthrough[0] = AUTH_STATE.OP_USER;
    fallthrough[1] = 64;
    @memset(fallthrough[2..66], 'a');
    fallthrough[66] = AUTH_STATE.OP_EMPTY_AUTH;
    fallthrough[67] = 0;
    fallthrough[68] = AUTH_STATE.OP_COMMIT;
    fallthrough[69] = 0;
    const r1 = try runOnce(t, &fallthrough);
    try std.testing.expectEqual(FuzzResult.crash, r1[0]);
    try std.testing.expectEqual(AUTH_STATE.SITE_ALLOW_WITHOUT_PROOF, r1[1]);

    // Explicit proof + oversized principal (>63 bytes) -> truncation finding.
    var trunc: [2 + 64 + 8]u8 = undefined;
    trunc[0] = AUTH_STATE.OP_USER;
    trunc[1] = 64;
    @memset(trunc[2..66], 'b');
    @memcpy(trunc[66..72], "\x03\x04OKAY");
    trunc[72] = AUTH_STATE.OP_COMMIT;
    trunc[73] = 0;
    const r2 = try runOnce(t, &trunc);
    try std.testing.expectEqual(FuzzResult.crash, r2[0]);
    try std.testing.expectEqual(AUTH_STATE.SITE_TRUNCATED_PRINCIPAL, r2[1]);

    // Explicit proof + duplicate principal claim -> duplicate finding.
    const dup = "\x01\x05alice\x01\x08postgres\x03\x04OKAY\x04\x00";
    const r3 = try runOnce(t, dup);
    try std.testing.expectEqual(FuzzResult.crash, r3[0]);
    try std.testing.expectEqual(AUTH_STATE.SITE_DUPLICATE_PRINCIPAL, r3[1]);
}
