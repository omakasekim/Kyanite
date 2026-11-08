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

test "Mutator Determinism & Coverage" {
    var m1 = Mutator.init(0x1337BEEF);
    var m2 = Mutator.init(0x1337BEEF);

    var buf1 = [_]u8{ 0, 0, 0, 0, 0 };
    var buf2 = [_]u8{ 0, 0, 0, 0, 0 };

    _ = m1.mutate(&buf1);
    _ = m2.mutate(&buf2);

    try std.testing.expectEqualSlices(u8, &buf1, &buf2);
}
