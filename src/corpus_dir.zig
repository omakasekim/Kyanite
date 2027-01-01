//! On-disk corpus and crash storage. Inputs are stored one per file, named
//! by a prefix and the 64-bit Wyhash of their contents, so saving is
//! idempotent and loading in name order is deterministic regardless of the
//! directory iteration order of the file system.

const std = @import("std");
const Io = std.Io;

/// Files larger than this are skipped when loading.
pub const MAX_FILE_SIZE: usize = 1 << 20;
pub const NAME_LEN_MAX = 96;

pub fn contentHash(data: []const u8) u64 {
    return std.hash.Wyhash.hash(0x4B59_414E_4954_4521, data);
}

/// Builds `<prefix><16 hex digits>` into `buf`.
pub fn fileName(buf: *[NAME_LEN_MAX]u8, prefix: []const u8, data: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "{s}{x:0>16}", .{ prefix, contentHash(data) });
}

/// Creates `dir_path` (and parents) if needed.
pub fn ensureDir(io: Io, dir_path: []const u8) !void {
    Io.Dir.cwd().createDirPath(io, dir_path) catch |err| switch (err) {
        // Also the answer for a symbolic link, which may lead to a directory.
        error.NotDir => {
            var dir = try Io.Dir.cwd().openDir(io, dir_path, .{});
            dir.close(io);
        },
        else => return err,
    };
}

/// Writes `data` to `<dir_path>/<prefix><hash>` unless a file with that
/// name already exists. Returns true when a new file was written. The file
/// appears under its name only when it is complete, so an interrupted or failed
/// write cannot leave a cut-off input behind that later saves would keep.
pub fn save(io: Io, dir_path: []const u8, prefix: []const u8, data: []const u8) !bool {
    var name_buf: [NAME_LEN_MAX]u8 = undefined;
    const name = try fileName(&name_buf, prefix, data);
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{});
    defer dir.close(io);
    if (dir.statFile(io, name, .{ .follow_symlinks = false })) |_| return false else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    var file = try dir.createFileAtomic(io, name, .{ .replace = true });
    defer file.deinit(io);
    try file.file.writeStreamingAll(io, data);
    try file.replace(io);
    return true;
}

/// Deletes the file `save` wrote for `data`.
pub fn remove(io: Io, dir_path: []const u8, prefix: []const u8, hash: u64) !void {
    var name_buf: [NAME_LEN_MAX]u8 = undefined;
    const name = try std.fmt.bufPrint(&name_buf, "{s}{x:0>16}", .{ prefix, hash });
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{});
    defer dir.close(io);
    try dir.deleteFile(io, name);
}

pub const Loaded = struct {
    names: [][]u8,
    inputs: [][]u8,
    skipped: usize,

    pub fn deinit(self: *Loaded, gpa: std.mem.Allocator) void {
        for (self.names) |n| gpa.free(n);
        for (self.inputs) |d| gpa.free(d);
        gpa.free(self.names);
        gpa.free(self.inputs);
    }
};

fn lessThanName(_: void, a: []u8, b: []u8) bool {
    return std.mem.lessThan(u8, a, b);
}

/// Loads every regular, non-hidden file in `dir_path`, sorted by name.
/// Files over `MAX_FILE_SIZE` are counted in `skipped` rather than loaded.
pub fn load(io: Io, gpa: std.mem.Allocator, dir_path: []const u8) !Loaded {
    var dir = try Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
    defer dir.close(io);

    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| gpa.free(n);
        names.deinit(gpa);
    }
    var it = dir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file or entry.name.len == 0 or entry.name[0] == '.') continue;
        const owned = try gpa.dupe(u8, entry.name);
        names.append(gpa, owned) catch |e| {
            gpa.free(owned);
            return e;
        };
    }
    std.mem.sort([]u8, names.items, {}, lessThanName);

    var kept_names: std.ArrayList([]u8) = .empty;
    var inputs: std.ArrayList([]u8) = .empty;
    errdefer {
        for (kept_names.items) |n| gpa.free(n);
        for (inputs.items) |d| gpa.free(d);
        kept_names.deinit(gpa);
        inputs.deinit(gpa);
    }
    try kept_names.ensureTotalCapacity(gpa, names.items.len);
    try inputs.ensureTotalCapacity(gpa, names.items.len);
    var skipped: usize = 0;
    for (names.items) |*name| {
        const data = dir.readFileAlloc(io, name.*, gpa, .limited(MAX_FILE_SIZE + 1)) catch |err| switch (err) {
            error.StreamTooLong => {
                skipped += 1;
                continue;
            },
            else => return err,
        };
        if (data.len > MAX_FILE_SIZE) {
            gpa.free(data);
            skipped += 1;
            continue;
        }
        inputs.appendAssumeCapacity(data);
        kept_names.appendAssumeCapacity(name.*);
        name.* = &.{}; // ownership moved
    }
    // Free the names that were not moved (zero-length slices free as no-ops).
    for (names.items) |n| if (n.len != 0) gpa.free(n);
    names.clearRetainingCapacity();

    const out_names = try kept_names.toOwnedSlice(gpa);
    errdefer {
        for (out_names) |n| gpa.free(n);
        gpa.free(out_names);
    }
    const out_inputs = try inputs.toOwnedSlice(gpa);
    return .{ .names = out_names, .inputs = out_inputs, .skipped = skipped };
}

test "save is idempotent and load returns name-sorted contents" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const base_len = try tmp.dir.realPath(io, &path_buf);
    const base = path_buf[0..base_len];
    const corpus = try std.fmt.allocPrint(gpa, "{s}/nested/corpus", .{base});
    defer gpa.free(corpus);

    try ensureDir(io, corpus);
    try std.testing.expect(try save(io, corpus, "id-", "first"));
    try std.testing.expect(try save(io, corpus, "id-", "second"));
    try std.testing.expect(!try save(io, corpus, "id-", "first"));
    try std.testing.expect(try save(io, corpus, "id-", ""));

    // Hidden files, subdirectories and oversized files are not inputs.
    var dir = try Io.Dir.cwd().openDir(io, corpus, .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = ".hidden", .data = "x" });
    try dir.createDir(io, "subdir", .default_dir);
    const big = try gpa.alloc(u8, MAX_FILE_SIZE + 1);
    defer gpa.free(big);
    @memset(big, 'B');
    try dir.writeFile(io, .{ .sub_path = "zz-big", .data = big });

    var loaded = try load(io, gpa, corpus);
    defer loaded.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 3), loaded.inputs.len);
    try std.testing.expectEqual(@as(usize, 1), loaded.skipped);
    for (1..loaded.names.len) |i| {
        try std.testing.expect(std.mem.lessThan(u8, loaded.names[i - 1], loaded.names[i]));
    }
    for (loaded.names, loaded.inputs) |n, d| {
        var buf: [NAME_LEN_MAX]u8 = undefined;
        try std.testing.expectEqualStrings(try fileName(&buf, "id-", d), n);
    }
}

fn loadAndFree(gpa: std.mem.Allocator, io: Io, path: []const u8) !void {
    var loaded = try load(io, gpa, path);
    defer loaded.deinit(gpa);
    try std.testing.expectEqual(@as(usize, 2), loaded.inputs.len);
}

test "loading returns every failed allocation and leaks nothing" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const base = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    try std.testing.expect(try save(io, base, "id-", "first"));
    try std.testing.expect(try save(io, base, "id-", "second"));
    // A skipped file makes the lists shrink at the end, which allocates.
    const big = try gpa.alloc(u8, MAX_FILE_SIZE + 1);
    defer gpa.free(big);
    @memset(big, 'B');
    try tmp.dir.writeFile(io, .{ .sub_path = "zz-big", .data = big });
    try std.testing.checkAllAllocationFailures(gpa, loadAndFree, .{ io, base });
}

test "a symbolic link to a directory is accepted as a directory" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const base = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    try tmp.dir.createDir(io, "real", .default_dir);
    try tmp.dir.writeFile(io, .{ .sub_path = "file", .data = "" });
    for ([_][]const u8{ "real", "file", "missing" }, [_]?anyerror{ null, error.NotDir, error.FileNotFound }) |to, want| {
        const name = try std.fmt.allocPrint(gpa, "{s}/to-{s}", .{ base, to });
        defer gpa.free(name);
        try Io.Dir.cwd().symLink(io, to, name, .{});
        if (want) |e| {
            try std.testing.expectError(e, ensureDir(io, name));
        } else {
            try ensureDir(io, name);
            try std.testing.expect(try save(io, name, "id-", "x"));
        }
    }
}

test "remove deletes only the named input" {
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const base = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    _ = try save(io, base, "crash-s1-", "a");
    _ = try save(io, base, "crash-s1-", "b");
    try remove(io, base, "crash-s1-", contentHash("a"));
    try std.testing.expectError(error.FileNotFound, remove(io, base, "crash-s1-", contentHash("a")));
    var loaded = try load(io, std.testing.allocator, base);
    defer loaded.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(usize, 1), loaded.inputs.len);
    try std.testing.expectEqualStrings("b", loaded.inputs[0]);
}
