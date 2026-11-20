//! Edge coverage feedback in the style of AFL: a 64 KiB map of saturating
//! 8-bit edge hit counters, hit-count bucketing, and a "virgin" map that
//! remembers every (edge, bucket) pair already observed.
//!
//! The trace map keeps a list of the edges touched during the current
//! execution so that resetting, classifying and comparing cost time
//! proportional to the edges actually hit instead of the full map.

const std = @import("std");

pub const MAP_BITS = 16;
pub const MAP_SIZE: usize = 1 << MAP_BITS;
/// Touched edges tracked sparsely per execution. Past this the map falls
/// back to full scans, which stay correct but are slower.
pub const MAX_TOUCHED: usize = 8192;

pub const EdgeIndex = u16;

/// Maps a raw hit count to its bucket bit (AFL classes):
/// 0, 1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+.
pub fn bucket(count: u8) u8 {
    return switch (count) {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4...7 => 8,
        8...15 => 16,
        16...31 => 32,
        32...127 => 64,
        128...255 => 128,
    };
}

pub const NewCoverage = enum(u8) {
    none = 0,
    /// A known edge reached a new hit-count bucket.
    new_hits = 1,
    /// An edge never seen before was hit.
    new_edges = 2,
};

pub const CoverageMap = struct {
    trace: []u8,
    touched: []EdgeIndex,
    touched_len: usize,
    overflow: bool,
    prev_loc: u32,

    pub fn init(gpa: std.mem.Allocator) !CoverageMap {
        const trace = try gpa.alloc(u8, MAP_SIZE);
        errdefer gpa.free(trace);
        const touched = try gpa.alloc(EdgeIndex, MAX_TOUCHED);
        @memset(trace, 0);
        return .{ .trace = trace, .touched = touched, .touched_len = 0, .overflow = false, .prev_loc = 0 };
    }

    pub fn deinit(self: *CoverageMap, gpa: std.mem.Allocator) void {
        gpa.free(self.trace);
        gpa.free(self.touched);
    }

    /// Clears the trace from the previous execution.
    pub fn reset(self: *CoverageMap) void {
        if (self.overflow) {
            @memset(self.trace, 0);
        } else {
            for (self.touched[0..self.touched_len]) |e| self.trace[e] = 0;
        }
        self.touched_len = 0;
        self.overflow = false;
        self.prev_loc = 0;
    }

    /// Records the transition from the previous location to `loc`. The
    /// edge index is `hash(loc) ^ (hash(prev) >> 1)` so A->B and B->A differ.
    pub inline fn hit(self: *CoverageMap, loc: u32) void {
        const cur = scramble(loc);
        const edge: EdgeIndex = @truncate(cur ^ self.prev_loc);
        self.prev_loc = cur >> 1;
        self.hitEdge(edge);
    }

    /// Increments one edge counter directly, saturating at 255.
    pub inline fn hitEdge(self: *CoverageMap, edge: EdgeIndex) void {
        if (self.trace[edge] == 0) {
            if (self.touched_len < self.touched.len) {
                self.touched[self.touched_len] = edge;
                self.touched_len += 1;
            } else {
                self.overflow = true;
            }
        }
        self.trace[edge] +|= 1;
    }

    /// The edges hit in this execution, or null if the sparse list overflowed.
    pub fn touchedEdges(self: *const CoverageMap) ?[]const EdgeIndex {
        if (self.overflow) return null;
        return self.touched[0..self.touched_len];
    }

    /// Replaces raw hit counts with their bucket bits.
    pub fn classify(self: *CoverageMap) void {
        if (self.touchedEdges()) |edges| {
            for (edges) |e| self.trace[e] = bucket(self.trace[e]);
        } else {
            for (self.trace) |*b| b.* = bucket(b.*);
        }
    }

    /// Number of distinct edges hit in this execution.
    pub fn countEdges(self: *const CoverageMap) usize {
        if (self.touchedEdges()) |edges| return edges.len;
        var n: usize = 0;
        for (self.trace) |b| n += @intFromBool(b != 0);
        return n;
    }

    /// Order-independent hash of the classified trace: two executions that
    /// hit the same edges with the same buckets hash equal.
    pub fn pathHash(self: *const CoverageMap) u64 {
        var acc: u64 = 0;
        var n: u64 = 0;
        if (self.touchedEdges()) |edges| {
            for (edges) |e| {
                acc +%= mixEdge(e, self.trace[e]);
                n += 1;
            }
        } else {
            for (self.trace, 0..) |b, i| {
                if (b == 0) continue;
                acc +%= mixEdge(@intCast(i), b);
                n += 1;
            }
        }
        return splitmix(acc ^ (n *% 0x9E3779B97F4A7C15));
    }
};

pub const VirginMap = struct {
    /// A set bit means that bucket of that edge has never been seen.
    bits: []u8,
    edges_seen: usize,

    pub fn init(gpa: std.mem.Allocator) !VirginMap {
        const bits = try gpa.alloc(u8, MAP_SIZE);
        @memset(bits, 0xFF);
        return .{ .bits = bits, .edges_seen = 0 };
    }

    pub fn deinit(self: *VirginMap, gpa: std.mem.Allocator) void {
        gpa.free(self.bits);
    }

    /// Compares a classified trace against everything seen so far and, when
    /// `update` is true, merges it in.
    pub fn check(self: *VirginMap, trace: *const CoverageMap, update: bool) NewCoverage {
        var result: NewCoverage = .none;
        if (trace.touchedEdges()) |edges| {
            for (edges) |e| result = self.checkOne(e, trace.trace[e], update, result);
        } else {
            for (trace.trace, 0..) |b, i| {
                if (b != 0) result = self.checkOne(@intCast(i), b, update, result);
            }
        }
        return result;
    }

    inline fn checkOne(self: *VirginMap, e: EdgeIndex, b: u8, update: bool, prev: NewCoverage) NewCoverage {
        const v = self.bits[e];
        if (b & v == 0) return prev;
        const fresh_edge = v == 0xFF;
        if (update) {
            self.bits[e] = v & ~b;
            if (fresh_edge) self.edges_seen += 1;
        }
        const now: NewCoverage = if (fresh_edge) .new_edges else .new_hits;
        return if (@backingInt(now) > @backingInt(prev)) now else prev;
    }
};

inline fn scramble(x: u32) u32 {
    var h = x *% 0x9E3779B1;
    h ^= h >> 15;
    h *%= 0x85EBCA77;
    h ^= h >> 13;
    return h;
}

inline fn mixEdge(e: EdgeIndex, b: u8) u64 {
    return splitmix((@as(u64, e) << 8) | b);
}

pub fn splitmix(x: u64) u64 {
    var z = x +% 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) *% 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) *% 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

test "bucket boundaries follow the AFL hit-count classes" {
    const cases = [_][2]u8{
        .{ 0, 0 },     .{ 1, 1 },     .{ 2, 2 },   .{ 3, 4 },   .{ 4, 8 },   .{ 7, 8 },
        .{ 8, 16 },    .{ 15, 16 },   .{ 16, 32 }, .{ 31, 32 }, .{ 32, 64 }, .{ 127, 64 },
        .{ 128, 128 }, .{ 255, 128 },
    };
    for (cases) |c| try std.testing.expectEqual(c[1], bucket(c[0]));
}

test "virgin map reports new edges, then new buckets, then nothing" {
    const gpa = std.testing.allocator;
    var cov = try CoverageMap.init(gpa);
    defer cov.deinit(gpa);
    var virgin = try VirginMap.init(gpa);
    defer virgin.deinit(gpa);

    cov.hitEdge(10);
    cov.classify();
    try std.testing.expectEqual(NewCoverage.new_edges, virgin.check(&cov, true));
    try std.testing.expectEqual(@as(usize, 1), virgin.edges_seen);
    try std.testing.expectEqual(NewCoverage.none, virgin.check(&cov, true));

    cov.reset();
    for (0..5) |_| cov.hitEdge(10);
    cov.classify();
    try std.testing.expectEqual(NewCoverage.new_hits, virgin.check(&cov, false));
    // A dry check must not consume the novelty.
    try std.testing.expectEqual(NewCoverage.new_hits, virgin.check(&cov, true));
    try std.testing.expectEqual(NewCoverage.none, virgin.check(&cov, true));
    try std.testing.expectEqual(@as(usize, 1), virgin.edges_seen);
}

test "counters saturate instead of wrapping to zero" {
    const gpa = std.testing.allocator;
    var cov = try CoverageMap.init(gpa);
    defer cov.deinit(gpa);
    for (0..1000) |_| cov.hitEdge(7);
    try std.testing.expectEqual(@as(u8, 255), cov.trace[7]);
    try std.testing.expectEqual(@as(usize, 1), cov.touchedEdges().?.len);
}

test "sparse and overflowed traces classify and hash identically" {
    const gpa = std.testing.allocator;
    var a = try CoverageMap.init(gpa);
    defer a.deinit(gpa);
    var b = try CoverageMap.init(gpa);
    defer b.deinit(gpa);

    for (0..100) |i| {
        for (0..(i % 9) + 1) |_| a.hitEdge(@intCast(i * 37));
    }
    for (0..100) |i| {
        for (0..(i % 9) + 1) |_| b.hitEdge(@intCast(i * 37));
    }
    b.overflow = true; // force the full-scan path
    a.classify();
    b.classify();
    try std.testing.expectEqualSlices(u8, a.trace, b.trace);
    try std.testing.expectEqual(a.pathHash(), b.pathHash());
    try std.testing.expectEqual(a.countEdges(), b.countEdges());

    b.reset();
    for (b.trace) |x| try std.testing.expectEqual(@as(u8, 0), x);
}

test "edge direction matters and reset clears the trace" {
    const gpa = std.testing.allocator;
    var cov = try CoverageMap.init(gpa);
    defer cov.deinit(gpa);
    cov.hit(1);
    cov.hit(2);
    cov.classify();
    const ab = cov.pathHash();
    cov.reset();
    cov.hit(2);
    cov.hit(1);
    cov.classify();
    try std.testing.expect(ab != cov.pathHash());
    cov.reset();
    for (cov.trace) |x| try std.testing.expectEqual(@as(u8, 0), x);
}
