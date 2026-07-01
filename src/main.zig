const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    //CLI commands
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();

    _ = args.next() orelse return;

    var child_args: std.ArrayList([]const u8) = .empty;
    while (args.next()) |arg| {
        try child_args.append(allocator, arg);
    }

    const argsv = try child_args.toOwnedSlice(allocator);

    // Spawn child process using inhertied stdio
    var child = try std.process.spawn(io, .{
        .argv = argsv,
        .stdin = .inherit,
        .stdout = .inherit,
        .stderr = .inherit,
    });

    // Forward exit code
    const term = try child.wait(io);
    switch (term) {
        .exited => |code| std.process.exit(code),
        .signal => |sig| std.process.exit(@as(u8, @truncate(128 + @intFromEnum(sig)))),
        .stopped => std.process.exit(1),
        .unknown => std.process.exit(1),
    }
}
