const std = @import("std");

pub const PAGE_SIZE: usize = 4096;
pub const MAX_PAGES: usize = 256; // 1 MB snapshot sandbox

pub const FuzzResult = enum {
    ok,
    crash,
    hang,
};

pub const TargetFn = *const fn (mem: [*]u8, len: usize, input: []const u8) FuzzResult;

pub const SnapshotEngine = struct {
    allocator: std.mem.Allocator,
    num_pages: usize,
    master_memory: []align(PAGE_SIZE) u8,
    work_memory: []align(PAGE_SIZE) u8,
    dirty_mask: [MAX_PAGES / 64]u64,
    rollback_count: usize,
    page_restores: usize,
    /// Pages found modified by `auditRollback` without having been marked dirty.
    untracked_restores: usize,

    pub fn init(allocator: std.mem.Allocator, num_pages: usize) !SnapshotEngine {
        if (num_pages > MAX_PAGES) return error.ExceedsMaxPages;

        const total_size = num_pages * PAGE_SIZE;
        const master = try allocator.alignedAlloc(u8, .fromByteUnits(PAGE_SIZE), total_size);
        errdefer allocator.free(master);

        const work = try allocator.alignedAlloc(u8, .fromByteUnits(PAGE_SIZE), total_size);
        errdefer allocator.free(work);

        @memset(master, 0);
        @memset(work, 0);

        return SnapshotEngine{
            .allocator = allocator,
            .num_pages = num_pages,
            .master_memory = master,
            .work_memory = work,
            .dirty_mask = @splat(0),
            .rollback_count = 0,
            .page_restores = 0,
            .untracked_restores = 0,
        };
    }

    pub fn deinit(self: *SnapshotEngine) void {
        self.allocator.free(self.master_memory);
        self.allocator.free(self.work_memory);
    }

    pub fn capture(self: *SnapshotEngine, source_state: []const u8) void {
        const copy_len = @min(self.master_memory.len, source_state.len);
        @memcpy(self.master_memory[0..copy_len], source_state[0..copy_len]);
        // Resynchronise the whole work region, not only the copied prefix,
        // so stale writes past the captured state cannot survive a capture.
        @memcpy(self.work_memory, self.master_memory);
        self.clearDirty();
    }

    pub inline fn markPageDirty(self: *SnapshotEngine, page_idx: usize) void {
        if (page_idx >= self.num_pages) return;
        const word_idx = page_idx / 64;
        const bit_idx: u6 = @intCast(page_idx % 64);
        self.dirty_mask[word_idx] |= (@as(u64, 1) << bit_idx);
    }

    pub inline fn isPageDirty(self: *const SnapshotEngine, page_idx: usize) bool {
        if (page_idx >= self.num_pages) return false;
        const word_idx = page_idx / 64;
        const bit_idx: u6 = @intCast(page_idx % 64);
        return (self.dirty_mask[word_idx] & (@as(u64, 1) << bit_idx)) != 0;
    }

    /// Marks every page overlapping `[offset, offset + len)` dirty. Ranges
    /// outside the sandbox are clamped to it.
    pub fn markRangeDirty(self: *SnapshotEngine, offset: usize, len: usize) void {
        if (len == 0 or offset >= self.work_memory.len) return;
        const end = offset + @min(len, self.work_memory.len - offset);
        var page = offset / PAGE_SIZE;
        const last = (end - 1) / PAGE_SIZE;
        while (page <= last) : (page += 1) self.markPageDirty(page);
    }

    /// Bounds-checked write into the work memory that marks every touched
    /// page dirty, including writes that straddle page boundaries. Offsets
    /// and lengths that would overflow or leave the sandbox are rejected
    /// without writing anything.
    pub fn writeTracked(self: *SnapshotEngine, offset: usize, bytes: []const u8) error{OutOfBounds}!void {
        if (bytes.len == 0) return;
        const end = std.math.add(usize, offset, bytes.len) catch return error.OutOfBounds;
        if (end > self.work_memory.len) return error.OutOfBounds;
        @memcpy(self.work_memory[offset..end], bytes);
        self.markRangeDirty(offset, bytes.len);
    }

    /// Number of pages currently marked dirty.
    pub fn dirtyCount(self: *const SnapshotEngine) usize {
        var n: usize = 0;
        for (self.dirty_mask) |w| n += @popCount(w);
        return n;
    }

    /// Returns the index of the first page whose work memory differs from
    /// the captured baseline, or null when the sandbox is pristine.
    pub fn firstDivergentPage(self: *const SnapshotEngine) ?usize {
        for (0..self.num_pages) |p| {
            const off = p * PAGE_SIZE;
            if (!std.mem.eql(u8, self.work_memory[off .. off + PAGE_SIZE], self.master_memory[off .. off + PAGE_SIZE])) return p;
        }
        return null;
    }

    /// Restores dirty pages like `rollback`, then compares every remaining
    /// page with the baseline and repairs any that a target modified without
    /// marking. Returns how many untracked pages were repaired. Slower than
    /// `rollback`, but exact even against targets that bypass tracking.
    pub fn auditRollback(self: *SnapshotEngine) usize {
        self.rollback();
        var repaired: usize = 0;
        for (0..self.num_pages) |p| {
            const off = p * PAGE_SIZE;
            const work = self.work_memory[off .. off + PAGE_SIZE];
            const master = self.master_memory[off .. off + PAGE_SIZE];
            if (!std.mem.eql(u8, work, master)) {
                @memcpy(work, master);
                repaired += 1;
            }
        }
        self.untracked_restores += repaired;
        return repaired;
    }

    pub fn clearDirty(self: *SnapshotEngine) void {
        @memset(&self.dirty_mask, 0);
    }

    pub fn rollback(self: *SnapshotEngine) void {
        self.rollback_count += 1;
        for (0..self.dirty_mask.len) |w| {
            var mask = self.dirty_mask[w];
            if (mask == 0) continue;

            while (mask != 0) {
                const tz: u6 = @intCast(@ctz(mask));
                const page_idx = w * 64 + tz;
                if (page_idx < self.num_pages) {
                    const offset = page_idx * PAGE_SIZE;
                    @memcpy(
                        self.work_memory[offset .. offset + PAGE_SIZE],
                        self.master_memory[offset .. offset + PAGE_SIZE],
                    );
                    self.page_restores += 1;
                }
                mask &= mask - 1; // clear lowest set bit
            }
        }
        self.clearDirty();
    }

    pub fn executeOnce(self: *SnapshotEngine, target: TargetFn, input: []const u8) FuzzResult {
        const res = target(self.work_memory.ptr, self.work_memory.len, input);
        self.rollback();
        return res;
    }
};

test "SnapshotEngine Lifecycle & Sub-Microsecond Rollback" {
    const allocator = std.testing.allocator;
    var engine = try SnapshotEngine.init(allocator, 16);
    defer engine.deinit();

    // Baseline state: write signature to page 0 and page 5
    var initial_data: [16 * PAGE_SIZE]u8 = @splat(0xAA);
    engine.capture(&initial_data);

    try std.testing.expectEqual(@as(u8, 0xAA), engine.work_memory[0]);
    try std.testing.expectEqual(@as(u8, 0xAA), engine.work_memory[5 * PAGE_SIZE]);

    // Mutate page 2 and page 5
    engine.work_memory[2 * PAGE_SIZE + 10] = 0xFF;
    engine.markPageDirty(2);

    engine.work_memory[5 * PAGE_SIZE + 42] = 0x11;
    engine.markPageDirty(5);

    try std.testing.expect(engine.isPageDirty(2));
    try std.testing.expect(engine.isPageDirty(5));
    try std.testing.expect(!engine.isPageDirty(0));

    // Rollback
    engine.rollback();

    // Verify restored state
    try std.testing.expectEqual(@as(u8, 0xAA), engine.work_memory[2 * PAGE_SIZE + 10]);
    try std.testing.expectEqual(@as(u8, 0xAA), engine.work_memory[5 * PAGE_SIZE + 42]);
    try std.testing.expectEqual(@as(usize, 1), engine.rollback_count);
    try std.testing.expectEqual(@as(usize, 2), engine.page_restores);
}

fn fillPattern(buf: []u8, seed: u64) void {
    var prng = std.Random.DefaultPrng.init(seed);
    prng.random().bytes(buf);
}

test "tracked writes straddling page boundaries are fully rolled back" {
    const allocator = std.testing.allocator;
    var engine = try SnapshotEngine.init(allocator, 8);
    defer engine.deinit();
    const baseline = try allocator.alloc(u8, 8 * PAGE_SIZE);
    defer allocator.free(baseline);
    fillPattern(baseline, 1);
    engine.capture(baseline);

    // Last byte of page 2 through the first bytes of page 4.
    const junk: [PAGE_SIZE + 8]u8 = @splat(0x5A);
    try engine.writeTracked(3 * PAGE_SIZE - 1, &junk);
    try std.testing.expect(engine.isPageDirty(2));
    try std.testing.expect(engine.isPageDirty(3));
    try std.testing.expect(engine.isPageDirty(4));
    try std.testing.expectEqual(@as(usize, 3), engine.dirtyCount());

    engine.rollback();
    try std.testing.expectEqualSlices(u8, baseline, engine.work_memory);
    try std.testing.expectEqual(@as(usize, 0), engine.dirtyCount());
}

test "hostile tracked writes are rejected without touching memory" {
    const allocator = std.testing.allocator;
    var engine = try SnapshotEngine.init(allocator, 2);
    defer engine.deinit();
    const one = [_]u8{0xEE};
    const two = [_]u8{ 0xEE, 0xEE };
    try std.testing.expectError(error.OutOfBounds, engine.writeTracked(2 * PAGE_SIZE, &one));
    try std.testing.expectError(error.OutOfBounds, engine.writeTracked(2 * PAGE_SIZE - 1, &two));
    try std.testing.expectError(error.OutOfBounds, engine.writeTracked(std.math.maxInt(usize), &one));
    try std.testing.expectError(error.OutOfBounds, engine.writeTracked(std.math.maxInt(usize) - 0, &two));
    try std.testing.expectEqual(@as(?usize, null), engine.firstDivergentPage());
    try std.testing.expectEqual(@as(usize, 0), engine.dirtyCount());

    // The last valid byte is accepted.
    try engine.writeTracked(2 * PAGE_SIZE - 1, &one);
    try std.testing.expect(engine.isPageDirty(1));
    engine.markRangeDirty(std.math.maxInt(usize) - 3, 100); // clamped, no overflow
    var far: usize = MAX_PAGES + 5;
    _ = &far;
    engine.markPageDirty(far); // ignored
    engine.rollback();
    try std.testing.expectEqual(@as(?usize, null), engine.firstDivergentPage());
}

test "property: random tracked writes always roll back to the exact baseline" {
    const allocator = std.testing.allocator;
    const pages = 70; // spans two words of the dirty mask
    var engine = try SnapshotEngine.init(allocator, pages);
    defer engine.deinit();
    const baseline = try allocator.alloc(u8, pages * PAGE_SIZE);
    defer allocator.free(baseline);
    fillPattern(baseline, 0xBA5E);
    engine.capture(baseline);

    var prng = std.Random.DefaultPrng.init(0xF00D);
    const r = prng.random();
    var scratch: [3 * PAGE_SIZE]u8 = undefined;
    for (0..300) |_| {
        const writes = r.intRangeAtMost(usize, 1, 12);
        for (0..writes) |_| {
            const len = r.intRangeAtMost(usize, 1, scratch.len);
            const off = r.uintLessThan(usize, pages * PAGE_SIZE);
            r.bytes(scratch[0..len]);
            engine.writeTracked(off, scratch[0..len]) catch {
                try std.testing.expect(off + len > pages * PAGE_SIZE);
            };
        }
        engine.rollback();
        try std.testing.expectEqual(@as(?usize, null), engine.firstDivergentPage());
    }
    try std.testing.expectEqualSlices(u8, baseline, engine.work_memory);
}

test "audit rollback repairs writes that bypass dirty tracking" {
    const allocator = std.testing.allocator;
    const pages = 130;
    var engine = try SnapshotEngine.init(allocator, pages);
    defer engine.deinit();
    const baseline = try allocator.alloc(u8, pages * PAGE_SIZE);
    defer allocator.free(baseline);
    fillPattern(baseline, 77);
    engine.capture(baseline);

    // One tracked write plus raw writes the engine is never told about,
    // including the first and last byte of the sandbox.
    try engine.writeTracked(5 * PAGE_SIZE, "tracked");
    engine.work_memory[0] ^= 0xFF;
    engine.work_memory[64 * PAGE_SIZE + 17] ^= 0x01;
    engine.work_memory[pages * PAGE_SIZE - 1] ^= 0x80;

    // A plain rollback restores only the tracked page.
    engine.rollback();
    try std.testing.expectEqual(@as(?usize, 0), engine.firstDivergentPage());

    try engine.writeTracked(5 * PAGE_SIZE, "tracked");
    const repaired = engine.auditRollback();
    try std.testing.expectEqual(@as(usize, 3), repaired);
    try std.testing.expectEqual(@as(usize, 3), engine.untracked_restores);
    try std.testing.expectEqualSlices(u8, baseline, engine.work_memory);
    try std.testing.expectEqual(@as(usize, 0), engine.auditRollback());
}

test "capture resynchronises the whole work region" {
    const allocator = std.testing.allocator;
    var engine = try SnapshotEngine.init(allocator, 4);
    defer engine.deinit();
    engine.work_memory[3 * PAGE_SIZE + 9] = 0x42; // stale, untracked
    const short = [_]u8{ 1, 2, 3 };
    engine.capture(&short);
    try std.testing.expectEqual(@as(?usize, null), engine.firstDivergentPage());
    try std.testing.expectEqual(@as(u8, 3), engine.work_memory[2]);
}
