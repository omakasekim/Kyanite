//! Test-case minimization by delta debugging (Zeller's ddmin) followed by a
//! byte canonicalization pass. The oracle decides whether a candidate still
//! reproduces the behaviour of interest; the result is 1-minimal: removing
//! any single byte makes the oracle fail.

const std = @import("std");

pub const Result = struct {
    data: []u8,
    /// Oracle invocations spent.
    tests: usize,
    /// The result is 1-minimal. False when the test budget ran out first or the
    /// original input did not reproduce.
    complete: bool,
};

/// Bytes replaced during canonicalization, so minimized inputs are easier
/// to read and diff.
pub const CANONICAL_BYTE: u8 = '0';

/// `oracle` must provide `fn reproduces(self, candidate: []const u8) bool`
/// and is passed by pointer. The caller owns `Result.data`. If the original
/// input does not reproduce, it is returned unchanged.
pub fn minimize(gpa: std.mem.Allocator, input: []const u8, oracle: anytype, max_tests: usize) !Result {
    var tests: usize = 0;
    var cur = try gpa.dupe(u8, input);
    errdefer gpa.free(cur);
    const scratch = try gpa.alloc(u8, input.len);
    defer gpa.free(scratch);

    tests += 1;
    if (!oracle.reproduces(cur)) return .{ .data = cur, .tests = tests, .complete = false };

    var len = cur.len;
    // Each round runs ddmin, then a sliding sweep that removes small blocks at
    // every offset (ddmin's chunks are aligned, so it cannot drop e.g. a
    // three-byte record that straddles two chunks). Canonicalization can make a
    // previously necessary byte removable, so the passes repeat until none of
    // them changes anything.
    var complete = false;
    while (tests < max_tests) {
        len = ddminPass(cur, len, scratch, oracle, &tests, max_tests);
        const before = len;
        len = blockSweepPass(cur, len, scratch, oracle, &tests, max_tests);
        const canon = canonicalizePass(cur[0..len], oracle, &tests, max_tests);
        if (len == before and !canon) {
            complete = tests < max_tests;
            break;
        }
    }

    const out = try gpa.realloc(cur, len);
    return .{ .data = out, .tests = tests, .complete = complete };
}

fn ddminPass(cur: []u8, start_len: usize, scratch: []u8, oracle: anytype, tests: *usize, max_tests: usize) usize {
    var len = start_len;
    var n: usize = 2;
    outer: while (len >= 2 and tests.* < max_tests) {
        const chunk = (len + n - 1) / n;
        var start: usize = 0;
        while (start < len) : (start += chunk) {
            if (tests.* >= max_tests) break :outer;
            const end = @min(start + chunk, len);
            // Candidate is the complement of [start, end).
            @memcpy(scratch[0..start], cur[0..start]);
            @memcpy(scratch[start .. start + len - end], cur[end..len]);
            const cand_len = len - (end - start);
            tests.* += 1;
            if (oracle.reproduces(scratch[0..cand_len])) {
                @memcpy(cur[0..cand_len], scratch[0..cand_len]);
                len = cand_len;
                n = @max(n - 1, 2);
                continue :outer;
            }
        }
        if (n >= len) break;
        n = @min(n * 2, len);
    }
    if (len == 1 and tests.* < max_tests) {
        tests.* += 1;
        if (oracle.reproduces(cur[0..0])) len = 0;
    }
    return len;
}

/// Largest block length tried at every offset by the sweep pass.
pub const SWEEP_MAX_BLOCK: usize = 16;

/// Tries to remove every block of length SWEEP_MAX_BLOCK down to 2 at every
/// offset. Single bytes are already covered by ddmin's last granularity.
fn blockSweepPass(cur: []u8, start_len: usize, scratch: []u8, oracle: anytype, tests: *usize, max_tests: usize) usize {
    var len = start_len;
    var size: usize = @min(SWEEP_MAX_BLOCK, len -| 1);
    while (size >= 2) : (size -= 1) {
        var start: usize = 0;
        while (start + size <= len) {
            if (tests.* >= max_tests) return len;
            @memcpy(scratch[0..start], cur[0..start]);
            @memcpy(scratch[start .. len - size], cur[start + size .. len]);
            tests.* += 1;
            if (oracle.reproduces(scratch[0 .. len - size])) {
                len -= size;
                @memcpy(cur[0..len], scratch[0..len]);
            } else {
                start += 1;
            }
        }
    }
    return len;
}

/// Replaces bytes with `CANONICAL_BYTE` one at a time where the oracle
/// allows it. Returns whether anything changed.
fn canonicalizePass(cur: []u8, oracle: anytype, tests: *usize, max_tests: usize) bool {
    var changed = false;
    for (cur) |*b| {
        if (tests.* >= max_tests) break;
        if (b.* == CANONICAL_BYTE) continue;
        const saved = b.*;
        b.* = CANONICAL_BYTE;
        tests.* += 1;
        if (oracle.reproduces(cur)) {
            changed = true;
        } else {
            b.* = saved;
        }
    }
    return changed;
}

const SubsequenceOracle = struct {
    needle: []const u8,
    calls: usize = 0,

    fn reproduces(self: *SubsequenceOracle, cand: []const u8) bool {
        self.calls += 1;
        var j: usize = 0;
        for (cand) |c| {
            if (j < self.needle.len and c == self.needle[j]) j += 1;
        }
        return j == self.needle.len;
    }
};

test "block sweep removes a misaligned multi-byte record" {
    const gpa = std.testing.allocator;
    // Reproduces when "H" is followed by "X", and any bytes between them
    // come in whole three-byte groups "abc".
    const Grouped = struct {
        fn reproduces(_: *@This(), cand: []const u8) bool {
            if (cand.len < 2 or cand[0] != 'H' or cand[cand.len - 1] != 'X') return false;
            const mid = cand[1 .. cand.len - 1];
            if (mid.len % 3 != 0) return false;
            var i: usize = 0;
            while (i < mid.len) : (i += 3) {
                if (!std.mem.eql(u8, mid[i .. i + 3], "abc")) return false;
            }
            return true;
        }
    };
    var oracle = Grouped{};
    const res = try minimize(gpa, "HabcX", &oracle, 10_000);
    defer gpa.free(res.data);
    try std.testing.expectEqualStrings("HX", res.data);
}

test "ddmin reduces to the required subsequence" {
    const gpa = std.testing.allocator;
    var oracle = SubsequenceOracle{ .needle = "BUG" };
    const res = try minimize(gpa, "xxxxBxxxxxxxxxUxxxxxxxxxxxxxxxxGxxx", &oracle, 100_000);
    defer gpa.free(res.data);
    try std.testing.expectEqualStrings("BUG", res.data);
    try std.testing.expect(res.complete);
    try std.testing.expectEqual(oracle.calls, res.tests);
}

test "non-reproducing input is returned unchanged" {
    const gpa = std.testing.allocator;
    var oracle = SubsequenceOracle{ .needle = "Z" };
    const res = try minimize(gpa, "abc", &oracle, 100);
    defer gpa.free(res.data);
    try std.testing.expectEqualStrings("abc", res.data);
    try std.testing.expectEqual(@as(usize, 1), res.tests);
}

test "empty reproducer is found and the test budget is honoured" {
    const gpa = std.testing.allocator;
    var always = SubsequenceOracle{ .needle = "" };
    const res = try minimize(gpa, "anything at all", &always, 1000);
    defer gpa.free(res.data);
    try std.testing.expectEqual(@as(usize, 0), res.data.len);

    var oracle = SubsequenceOracle{ .needle = "q" };
    const capped = try minimize(gpa, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaq", &oracle, 3);
    defer gpa.free(capped.data);
    try std.testing.expect(capped.tests <= 3);
    try std.testing.expect(!capped.complete);
    try std.testing.expect(oracle.reproduces(capped.data));
}

const PredicateOracle = struct {
    /// Reproduces when the input sums to at least `threshold` and contains `must`.
    threshold: u32,
    must: u8,

    fn reproduces(self: *PredicateOracle, cand: []const u8) bool {
        var sum: u32 = 0;
        var seen = false;
        for (cand) |c| {
            sum += c;
            seen = seen or c == self.must;
        }
        return seen and sum >= self.threshold;
    }
};

test "canonicalization that enables further removal is followed by another ddmin pass" {
    const gpa = std.testing.allocator;
    // 200 + 3 * 20 = 260 reproduces; once the 20s become '0' (48) one of
    // them is no longer needed.
    var pred = PredicateOracle{ .threshold = 260, .must = 200 };
    const res = try minimize(gpa, &.{ 200, 20, 20, 20 }, &pred, 10_000);
    defer gpa.free(res.data);
    try std.testing.expectEqualSlices(u8, &.{ 200, '0', '0' }, res.data);
}

test "property: results reproduce, never grow, and are 1-minimal" {
    const gpa = std.testing.allocator;
    var prng = std.Random.DefaultPrng.init(0xD3B6);
    const r = prng.random();
    var buf: [96]u8 = undefined;
    for (0..150) |round| {
        const n = r.intRangeAtMost(usize, 1, buf.len);
        r.bytes(buf[0..n]);
        var sub = SubsequenceOracle{ .needle = buf[n / 3 .. n / 3 + @min(3, n - n / 3)] };
        var pred = PredicateOracle{ .threshold = @intCast(r.uintLessThan(u32, 600)), .must = buf[n / 2] };
        inline for (.{ &sub, &pred }) |oracle| {
            const original_reproduces = oracle.reproduces(buf[0..n]);
            const res = try minimize(gpa, buf[0..n], oracle, 1_000_000);
            defer gpa.free(res.data);
            try std.testing.expect(res.data.len <= n);
            if (!original_reproduces) {
                try std.testing.expectEqualSlices(u8, buf[0..n], res.data);
            } else {
                try std.testing.expect(oracle.reproduces(res.data));
                var tmp: [96]u8 = undefined;
                for (0..res.data.len) |i| {
                    @memcpy(tmp[0..i], res.data[0..i]);
                    @memcpy(tmp[i .. res.data.len - 1], res.data[i + 1 ..]);
                    if (oracle.reproduces(tmp[0 .. res.data.len - 1])) {
                        std.debug.print("not 1-minimal in round {d}\n", .{round});
                        return error.TestUnexpectedResult;
                    }
                }
            }
        }
    }
}
