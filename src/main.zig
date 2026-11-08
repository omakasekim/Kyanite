const std = @import("std");
pub const snapshot = @import("snapshot.zig");
pub const mutator = @import("mutator.zig");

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

pub fn main(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    var args = init.minimal.args.iterate();
    _ = args.next(); // skip prog name

    const cmd = args.next() orelse {
        printUsage();
        return;
    };

    if (std.mem.eql(u8, cmd, "fuzz")) {
        const count_str = args.next() orelse "100000";
        const count = std.fmt.parseInt(usize, count_str, 10) catch 100_000;

        std.debug.print("Kyanite: Starting snapshot fuzzing benchmark ({d} iterations)...\n", .{count});

        var engine = try snapshot.SnapshotEngine.init(allocator, 16);
        defer engine.deinit();

        var m = mutator.Mutator.init(0xC0FFEE);
        var input_buf = [_]u8{ 0, 0, 0, 0 };

        var crashes: usize = 0;
        const t0 = std.Io.Clock.Timestamp.now(init.io, .awake);

        for (0..count) |_| {
            _ = m.mutate(&input_buf);
            engine.markPageDirty(1);
            const res = engine.executeOnce(dummyTarget, &input_buf);
            if (res == .crash) {
                crashes += 1;
            }
        }

        const t1 = std.Io.Clock.Timestamp.now(init.io, .awake);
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
    } else {
        printUsage();
    }
}

fn printUsage() void {
    std.debug.print(
        \\Kyanite: Snapshot Fuzzing Harness via userfaultfd & Dirty Paging
        \\Usage:
        \\  kyanite fuzz [iterations]
        \\  kyanite --help
        \\
    , .{});
}

test {
    _ = @import("snapshot.zig");
    _ = @import("mutator.zig");
}
