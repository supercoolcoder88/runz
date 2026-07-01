const std = @import("std");
const print = std.debug.print;
const linux = std.os.linux;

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
    print("parsed {any}\n", .{argsv.len});

    const pid = linux.fork();
    if (pid < 0) {
        print("broke", .{});
        return;
    }

    if (pid == 0) {
        // Child process
        try runChild(io);
    } else {
        // Parent process
        print("this is parent process. Childs pid {any}\n", .{pid});
    }
}

const SyscallError = error{
    General,
    UnshareFailed,
    MountFailed,
    PivotRootFailed,
};

fn runChild(io: std.Io) SyscallError!void {
    try executeSyscall("unshare", linux.unshare, .{linux.CLONE.NEWNS});

    try executeSyscall("mount private", linux.mount, .{ null, "/", null, linux.MS.PRIVATE | linux.MS.REC, 0 });

    try executeSyscall("mkdir old root", linux.mkdir, .{ "./test/old_root", 0o755 });

    try executeSyscall("mount", linux.mount, .{ "./test", "./mount_point", null, linux.MS.BIND | linux.MS.REC, 0 });

    try executeSyscall("pivot_root", linux.pivot_root, .{ "./mount_point", "./mount_point/old_root" });

    try executeSyscall("chdir", linux.chdir, .{"/"});
    const file = std.Io.Dir.openFileAbsolute(io, "/file1.txt", .{}) catch {
        print("marker not visible after pivot\n", .{});
        return;
    };
    defer file.close(io);

    const stat = file.stat(io) catch {
        print("could not stat marker after pivot\n", .{});
        return SyscallError.General;
    };
    print("marker size after pivot: {d}\n", .{stat.size});

    // MUST DELETE old root
    try executeSyscall("unmount old_root", linux.umount2, .{ "/old_root", linux.MNT.DETACH });

    try executeSyscall("delete old_root", linux.rmdir, .{"/old_root"});
}

fn executeSyscall(name: []const u8, func: anytype, args: anytype) SyscallError!void {
    const rc: usize = @call(.auto, func, args);
    const status = linux.errno(rc);

    if (status != .SUCCESS) {
        print("{s} failed: errno={s} ({d})\n", .{
            name,
            @tagName(status),
            @intFromEnum(status),
        });
        return SyscallError.General;
    }

    return;
}
