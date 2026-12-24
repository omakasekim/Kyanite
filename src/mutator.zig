const std = @import("std");

pub const MutationType = enum {
    bitflip_1,
    bitflip_2,
    byte_arithmetic,
    byte_random,
};

pub const Mutator = struct {
    prng: std.Random.DefaultPrng,

    pub fn init(seed: u64) Mutator {
        return .{
            .prng = std.Random.DefaultPrng.init(seed),
        };
    }

    pub fn mutate(self: *Mutator, buffer: []u8) MutationType {
        if (buffer.len == 0) return .bitflip_1;
        const rand = self.prng.random();
        const mode = rand.enumValue(MutationType);
        const idx = rand.intRangeAtMost(usize, 0, buffer.len - 1);

        switch (mode) {
            .bitflip_1 => {
                const bit = rand.intRangeAtMost(u3, 0, 7);
                buffer[idx] ^= (@as(u8, 1) << bit);
            },
            .bitflip_2 => {
                const bit = rand.intRangeAtMost(u3, 0, 6);
                buffer[idx] ^= (@as(u8, 3) << bit);
            },
            .byte_arithmetic => {
                const delta: i8 = if (rand.boolean()) 1 else -1;
                buffer[idx] = @as(u8, @intCast(@as(i16, buffer[idx]) + delta & 0xFF));
            },
            .byte_random => {
                buffer[idx] = rand.int(u8);
            },
        }
        return mode;
    }
};

/// Mutation operators used by the havoc stage. Each is deterministic given
/// the PRNG state.
pub const Op = enum {
    flip_bit,
    flip_byte,
    flip_word,
    arith8,
    arith16,
    arith32,
    interesting8,
    interesting16,
    interesting32,
    random_byte,
    delete_block,
    clone_block,
    insert_constant,
    overwrite_block,
    splice,
    dict_insert,
    dict_overwrite,
};

pub const op_count = @typeInfo(Op).@"enum".field_names.len;

pub const interesting_8 = [_]i8{ -128, -1, 0, 1, 16, 32, 64, 100, 127 };
pub const interesting_16 = [_]i16{ -32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767 };
pub const interesting_32 = [_]i32{ -2147483648, -100663046, -32769, 32768, 65535, 65536, 100663045, 2147483647 };
pub const ARITH_MAX: u8 = 35;
pub const MAX_TOKEN_LEN: usize = 128;
/// Largest block a single block operator moves or inserts.
pub const MAX_BLOCK: usize = 1024;

/// A variable-length input stored in a fixed-capacity buffer, so mutation
/// never allocates.
pub const Input = struct {
    buf: []u8,
    len: usize,

    pub fn slice(self: *const Input) []u8 {
        return self.buf[0..self.len];
    }

    pub fn set(self: *Input, data: []const u8) void {
        self.len = @min(data.len, self.buf.len);
        @memcpy(self.buf[0..self.len], data[0..self.len]);
    }
};

/// Stacked "havoc" mutator: bit and byte flips, little and big endian
/// arithmetic, interesting values, block delete/clone/insert/overwrite,
/// splicing with another input, and dictionary token insert/overwrite.
pub const Havoc = struct {
    prng: std.Random.DefaultPrng,
    dict: []const []const u8,
    /// Per-operator application counts, for statistics.
    applied: [op_count]u64,

    pub fn init(seed: u64, dict: []const []const u8) Havoc {
        return .{ .prng = std.Random.DefaultPrng.init(seed), .dict = dict, .applied = @splat(0) };
    }

    /// Applies between 1 and 2^max_stack_pow operators. Returns how many
    /// were actually applied (an operator can be inapplicable, e.g. a block
    /// delete on a one-byte input). `splice_src` is another corpus entry.
    pub fn mutate(self: *Havoc, input: *Input, splice_src: ?[]const u8, max_stack_pow: u3) u32 {
        const r = self.prng.random();
        const stack = @as(u32, 1) << r.intRangeAtMost(u3, 0, max_stack_pow);
        var done: u32 = 0;
        for (0..stack) |_| {
            const op = r.enumValue(Op);
            if (self.apply(op, input, splice_src)) done += 1;
        }
        return done;
    }

    /// Applies one operator. Returns false (leaving the input unchanged)
    /// when the operator cannot apply to this input.
    pub fn apply(self: *Havoc, op: Op, input: *Input, splice_src: ?[]const u8) bool {
        const ok = self.applyInner(op, input, splice_src);
        if (ok) self.applied[@backingInt(op)] += 1;
        return ok;
    }

    fn applyInner(self: *Havoc, op: Op, input: *Input, splice_src: ?[]const u8) bool {
        const r = self.prng.random();
        const len = input.len;
        const b = input.buf;
        switch (op) {
            .flip_bit => {
                if (len == 0) return false;
                const bit = r.uintLessThan(usize, len * 8);
                b[bit / 8] ^= @as(u8, 0x80) >> @intCast(bit % 8);
            },
            .flip_byte => {
                if (len == 0) return false;
                b[r.uintLessThan(usize, len)] ^= 0xFF;
            },
            .flip_word => {
                if (len < 2) return false;
                const i = r.uintLessThan(usize, len - 1);
                b[i] ^= 0xFF;
                b[i + 1] ^= 0xFF;
            },
            .arith8 => {
                if (len == 0) return false;
                const i = r.uintLessThan(usize, len);
                const d = r.intRangeAtMost(u8, 1, ARITH_MAX);
                b[i] = if (r.boolean()) b[i] +% d else b[i] -% d;
            },
            .arith16 => return arith(u16, r, b[0..len]),
            .arith32 => return arith(u32, r, b[0..len]),
            .interesting8 => {
                if (len == 0) return false;
                const v = interesting_8[r.uintLessThan(usize, interesting_8.len)];
                b[r.uintLessThan(usize, len)] = @bitCast(v);
            },
            .interesting16 => return interesting(i16, &interesting_16, r, b[0..len]),
            .interesting32 => return interesting(i32, &interesting_32, r, b[0..len]),
            .random_byte => {
                if (len == 0) return false;
                const i = r.uintLessThan(usize, len);
                // XOR with a non-zero value guarantees the byte changes.
                b[i] ^= r.intRangeAtMost(u8, 1, 255);
            },
            .delete_block => {
                if (len < 2) return false;
                const del = chooseBlockLen(r, len - 1);
                const from = r.uintLessThan(usize, len - del + 1);
                std.mem.copyForwards(u8, b[from .. len - del], b[from + del .. len]);
                input.len = len - del;
            },
            .clone_block => {
                if (len == 0 or len >= b.len) return false;
                const clone = @min(chooseBlockLen(r, len), b.len - len);
                const src = r.uintLessThan(usize, len - clone + 1);
                const dst = r.uintLessThan(usize, len + 1);
                // Save the source bytes before shifting the tail.
                var tmp: [MAX_BLOCK]u8 = undefined;
                const n = @min(clone, tmp.len);
                @memcpy(tmp[0..n], b[src .. src + n]);
                insertGap(input, dst, n);
                @memcpy(b[dst .. dst + n], tmp[0..n]);
            },
            .insert_constant => {
                if (len >= b.len) return false;
                const n = @min(chooseBlockLen(r, @max(len, 1)), b.len - len);
                const dst = r.uintLessThan(usize, len + 1);
                const v = if (r.boolean() and len > 0) b[r.uintLessThan(usize, len)] else r.int(u8);
                insertGap(input, dst, n);
                @memset(b[dst .. dst + n], v);
            },
            .overwrite_block => {
                if (len < 2) return false;
                const n = chooseBlockLen(r, len - 1);
                const src = r.uintLessThan(usize, len - n + 1);
                const dst = r.uintLessThan(usize, len - n + 1);
                if (src == dst) return false;
                if (dst < src) {
                    std.mem.copyForwards(u8, b[dst .. dst + n], b[src .. src + n]);
                } else {
                    std.mem.copyBackwards(u8, b[dst .. dst + n], b[src .. src + n]);
                }
            },
            .splice => {
                const other = splice_src orelse return false;
                if (other.len < 2 or len < 2) return false;
                // Keep a head of this input and a tail of the other one.
                const cut_self = r.intRangeAtMost(usize, 1, len - 1);
                const cut_other = r.intRangeAtMost(usize, 1, other.len - 1);
                const tail = other[cut_other..];
                const n = @min(tail.len, b.len - cut_self);
                if (n == len - cut_self and std.mem.eql(u8, b[cut_self..len], tail[0..n])) return false;
                @memcpy(b[cut_self .. cut_self + n], tail[0..n]);
                input.len = cut_self + n;
            },
            .dict_insert => {
                if (self.dict.len == 0) return false;
                const tok = self.dict[r.uintLessThan(usize, self.dict.len)];
                if (tok.len == 0 or len + tok.len > b.len) return false;
                const dst = r.uintLessThan(usize, len + 1);
                insertGap(input, dst, tok.len);
                @memcpy(b[dst .. dst + tok.len], tok);
            },
            .dict_overwrite => {
                if (self.dict.len == 0) return false;
                const tok = self.dict[r.uintLessThan(usize, self.dict.len)];
                if (tok.len == 0 or tok.len > len) return false;
                const dst = r.uintLessThan(usize, len - tok.len + 1);
                @memcpy(b[dst .. dst + tok.len], tok);
            },
        }
        return true;
    }
};

/// Opens `n` bytes at `at`, moving the tail right. Caller guarantees room.
fn insertGap(input: *Input, at: usize, n: usize) void {
    const len = input.len;
    std.debug.assert(len + n <= input.buf.len and at <= len);
    std.mem.copyBackwards(u8, input.buf[at + n .. len + n], input.buf[at..len]);
    input.len = len + n;
}

/// Block lengths skewed toward small blocks, capped at `limit` (>= 1).
fn chooseBlockLen(r: std.Random, limit: usize) usize {
    const cap: usize = switch (r.uintLessThan(u8, 4)) {
        0, 1 => 8,
        2 => 64,
        else => MAX_BLOCK,
    };
    return r.intRangeAtMost(usize, 1, @max(1, @min(cap, limit)));
}

fn arith(comptime T: type, r: std.Random, b: []u8) bool {
    const n = @sizeOf(T);
    if (b.len < n) return false;
    const i = r.uintLessThan(usize, b.len - n + 1);
    const endian: std.builtin.Endian = if (r.boolean()) .little else .big;
    const v = std.mem.readInt(T, b[i..][0..n], endian);
    const d: T = r.intRangeAtMost(u8, 1, ARITH_MAX);
    std.mem.writeInt(T, b[i..][0..n], if (r.boolean()) v +% d else v -% d, endian);
    return true;
}

fn interesting(comptime T: type, table: []const T, r: std.Random, b: []u8) bool {
    const n = @sizeOf(T);
    if (b.len < n) return false;
    const U = @Int(.unsigned, @bitSizeOf(T));
    const i = r.uintLessThan(usize, b.len - n + 1);
    const endian: std.builtin.Endian = if (r.boolean()) .little else .big;
    const v: U = @bitCast(table[r.uintLessThan(usize, table.len)]);
    std.mem.writeInt(U, b[i..][0..n], v, endian);
    return true;
}

pub const DictError = error{ UnterminatedToken, BadEscape, TokenTooLong, EmptyToken, MissingQuote, TooManyTokens } || std.mem.Allocator.Error;

pub const MAX_TOKENS: usize = 4096;

/// Parses an AFL-style dictionary: one token per line, either `"value"` or
/// `name="value"`, with `\\`, `\"` and `\xNN` escapes. Blank lines and
/// lines starting with `#` are ignored. Tokens are owned by the caller;
/// free them with `freeDictionary`.
pub fn parseDictionary(gpa: std.mem.Allocator, text: []const u8) DictError![][]u8 {
    var tokens: std.ArrayList([]u8) = .empty;
    errdefer tokens.deinit(gpa);
    errdefer freeDictionary(gpa, tokens.items);

    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        const q = std.mem.indexOfScalar(u8, line, '"') orelse return error.MissingQuote;
        if (std.mem.lastIndexOfScalar(u8, line, '"').? == q) return error.UnterminatedToken;
        if (tokens.items.len >= MAX_TOKENS) return error.TooManyTokens;

        var tok: [MAX_TOKEN_LEN]u8 = undefined;
        var n: usize = 0;
        var i = q + 1;
        var closed = false;
        while (i < line.len) {
            const c = line[i];
            if (c == '"') {
                closed = true;
                i += 1;
                break;
            }
            var out: u8 = c;
            if (c == '\\') {
                if (i + 1 >= line.len) return error.BadEscape;
                switch (line[i + 1]) {
                    '\\', '"' => |e| {
                        out = e;
                        i += 2;
                    },
                    'x' => {
                        if (i + 3 >= line.len) return error.BadEscape;
                        // Not parseInt: that takes signs, so "\x+4" would pass.
                        const hi = std.fmt.charToDigit(line[i + 2], 16) catch return error.BadEscape;
                        const lo = std.fmt.charToDigit(line[i + 3], 16) catch return error.BadEscape;
                        out = hi << 4 | lo;
                        i += 4;
                    },
                    else => return error.BadEscape,
                }
            } else {
                i += 1;
            }
            if (n >= MAX_TOKEN_LEN) return error.TokenTooLong;
            tok[n] = out;
            n += 1;
        }
        if (!closed) return error.UnterminatedToken;
        if (std.mem.trim(u8, line[i..], " \t").len != 0) return error.UnterminatedToken;
        if (n == 0) return error.EmptyToken;
        const owned = try gpa.dupe(u8, tok[0..n]);
        tokens.append(gpa, owned) catch |e| {
            gpa.free(owned);
            return e;
        };
    }
    return tokens.toOwnedSlice(gpa);
}

pub fn freeDictionary(gpa: std.mem.Allocator, tokens: []const []u8) void {
    for (tokens) |t| gpa.free(t);
}

test "Mutator Determinism & Coverage" {
    var m1 = Mutator.init(0x1337BEEF);
    var m2 = Mutator.init(0x1337BEEF);

    var buf1 = [_]u8{ 0, 0, 0, 0, 0 };
    var buf2 = [_]u8{ 0, 0, 0, 0, 0 };

    _ = m1.mutate(&buf1);
    _ = m2.mutate(&buf2);

    try std.testing.expectEqualSlices(u8, &buf1, &buf2);
}

test "havoc is deterministic for a given seed" {
    const dict = [_][]const u8{ "KYAN", "\x00\xff" };
    var a_buf: [64]u8 = undefined;
    var b_buf: [64]u8 = undefined;
    var a = Input{ .buf = &a_buf, .len = 0 };
    var b = Input{ .buf = &b_buf, .len = 0 };
    a.set("hello world");
    b.set("hello world");
    var ha = Havoc.init(99, &dict);
    var hb = Havoc.init(99, &dict);
    for (0..2000) |_| {
        _ = ha.mutate(&a, "spliced input", 4);
        _ = hb.mutate(&b, "spliced input", 4);
        try std.testing.expectEqualSlices(u8, a.slice(), b.slice());
    }
}

test "property: every operator keeps length within capacity" {
    const dict = [_][]const u8{ "token", "x", "a-much-longer-dictionary-token" };
    var prng = std.Random.DefaultPrng.init(5);
    const r = prng.random();
    var h = Havoc.init(7, &dict);
    var buf: [48]u8 = undefined;
    var input = Input{ .buf = &buf, .len = 0 };
    for (0..20000) |_| {
        input.len = r.uintLessThan(usize, buf.len + 1);
        r.bytes(input.slice());
        const op = r.enumValue(Op);
        const before = input.len;
        const applied = h.apply(op, &input, "0123456789abcdef");
        try std.testing.expect(input.len <= buf.len);
        if (!applied) try std.testing.expectEqual(before, input.len);
        switch (op) {
            .flip_bit, .flip_byte, .flip_word, .arith8, .arith16, .arith32, .interesting8, .interesting16, .interesting32, .random_byte, .overwrite_block, .dict_overwrite => try std.testing.expectEqual(before, input.len),
            .delete_block => if (applied) try std.testing.expect(input.len < before and input.len >= 1),
            .clone_block, .insert_constant, .dict_insert => if (applied) try std.testing.expect(input.len > before),
            .splice => {},
        }
    }
    // Every operator is reachable.
    for (h.applied) |n| try std.testing.expect(n > 0);
}

test "byte operators change exactly what they claim" {
    var buf: [8]u8 = @splat(0);
    var input = Input{ .buf = &buf, .len = 8 };
    var h = Havoc.init(1, &.{});
    try std.testing.expect(h.apply(.random_byte, &input, null));
    var changed: usize = 0;
    for (buf) |c| changed += @intFromBool(c != 0);
    try std.testing.expectEqual(@as(usize, 1), changed);

    @memset(&buf, 0);
    try std.testing.expect(h.apply(.flip_bit, &input, null));
    var bits: usize = 0;
    for (buf) |c| bits += @popCount(c);
    try std.testing.expectEqual(@as(usize, 1), bits);

    var empty = Input{ .buf = &buf, .len = 0 };
    try std.testing.expect(!h.apply(.flip_byte, &empty, null));
    try std.testing.expect(!h.apply(.splice, &input, null));
    try std.testing.expect(!h.apply(.dict_insert, &input, null));
}

test "dictionary operators place whole tokens" {
    const dict = [_][]const u8{"MAGIC"};
    var buf: [32]u8 = undefined;
    var input = Input{ .buf = &buf, .len = 0 };
    input.set("abcdefgh");
    var h = Havoc.init(3, &dict);
    try std.testing.expect(h.apply(.dict_insert, &input, null));
    try std.testing.expectEqual(@as(usize, 13), input.len);
    try std.testing.expect(std.mem.indexOf(u8, input.slice(), "MAGIC") != null);
    input.set("abcdefgh");
    try std.testing.expect(h.apply(.dict_overwrite, &input, null));
    try std.testing.expectEqual(@as(usize, 8), input.len);
    try std.testing.expect(std.mem.indexOf(u8, input.slice(), "MAGIC") != null);
}

test "parse AFL dictionary format" {
    const gpa = std.testing.allocator;
    const text =
        \\# comment
        \\
        \\kw_magic="KYAN"
        \\"\x00\xffA"
        \\  quote="a\"b\\c"  
    ;
    const toks = try parseDictionary(gpa, text);
    defer gpa.free(toks);
    defer freeDictionary(gpa, toks);
    try std.testing.expectEqual(@as(usize, 3), toks.len);
    try std.testing.expectEqualStrings("KYAN", toks[0]);
    try std.testing.expectEqualSlices(u8, &.{ 0x00, 0xff, 'A' }, toks[1]);
    try std.testing.expectEqualStrings("a\"b\\c", toks[2]);
}

test "hostile dictionaries are rejected without leaking" {
    const gpa = std.testing.allocator;
    const bad = [_]struct { []const u8, DictError }{
        .{ "ok=\"x\"\nno_quotes", error.MissingQuote },
        .{ "\"abc", error.UnterminatedToken },
        .{ "\"ab\\q\"", error.BadEscape },
        .{ "\"\\x4\"", error.BadEscape },
        .{ "\"\\xZZ\"", error.BadEscape },
        .{ "\"\\x+4\"", error.BadEscape },
        .{ "\"\\x-0\"", error.BadEscape },
        .{ "\"\\", error.UnterminatedToken },
        .{ "\"\"", error.EmptyToken },
        .{ "\"a\" trailing", error.UnterminatedToken },
        .{ "\"a\"b\"", error.UnterminatedToken },
    };
    for (bad) |c| try std.testing.expectError(c[1], parseDictionary(gpa, c[0]));

    var long: [MAX_TOKEN_LEN + 3]u8 = @splat('A');
    long[0] = '"';
    long[long.len - 1] = '"';
    try std.testing.expectError(error.TokenTooLong, parseDictionary(gpa, &long));
}
