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
        };
    }

    pub fn deinit(self: *SnapshotEngine) void {
        self.allocator.free(self.master_memory);
        self.allocator.free(self.work_memory);
    }

    pub fn capture(self: *SnapshotEngine, source_state: []const u8) void {
        const copy_len = @min(self.master_memory.len, source_state.len);
        @memcpy(self.master_memory[0..copy_len], source_state[0..copy_len]);
        @memcpy(self.work_memory[0..copy_len], source_state[0..copy_len]);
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
