const std = @import("std");
const print = std.debug.print;
const linux = std.os.linux;

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;

    //CLI commands
    var args = try init.minimal.args.iterateAllocator(allocator);
    defer args.deinit();

    _ = args.next() orelse return;

    var child_args: std.ArrayList(?[*:0]const u8) = .empty;
    defer child_args.deinit(allocator);

    while (args.next()) |arg| {
        try child_args.append(allocator, arg.ptr);
    }

    if (child_args.items.len == 0) {
        try child_args.append(allocator, "/bin/sh");
    }

    const argv = try child_args.toOwnedSliceSentinel(allocator, null);
    defer allocator.free(argv);

    const fork_rc = linux.fork();
    if (linux.errno(fork_rc) != .SUCCESS) {
        print("fork failed: errno={s} ({d})\n", .{
            @tagName(linux.errno(fork_rc)),
            @intFromEnum(linux.errno(fork_rc)),
        });
        return;
    }

    if (fork_rc == 0) {
        // Child process
        try runChild(argv);
    } else {
        // Parent process
        const pid: linux.pid_t = @intCast(fork_rc);
        var child_status: u32 = 0;
        try executeSyscall("waitpid", linux.waitpid, .{ pid, &child_status, 0 });
        linux.exit(@intCast((child_status >> 8) & 0xff)); // NOTE: This is a bitwise math
    }
}

const SyscallError = error{
    General,
    UnshareFailed,
    MountFailed,
    PivotRootFailed,
};

fn runChild(argv: [*:null]const ?[*:0]const u8) SyscallError!void {
    try executeSyscall("unshare", linux.unshare, .{linux.CLONE.NEWNS});

    try executeSyscall("mount private", linux.mount, .{ null, "/", null, linux.MS.PRIVATE | linux.MS.REC, 0 });

    try executeSyscall("mkdir old root", linux.mkdir, .{ "./rootfs/old_root", 0o755 });

    try executeSyscall("mount", linux.mount, .{ "./rootfs", "./mount_point", null, linux.MS.BIND | linux.MS.REC, 0 });

    try executeSyscall("pivot_root", linux.pivot_root, .{ "./mount_point", "./mount_point/old_root" });

    try executeSyscall("chdir", linux.chdir, .{"/"});

    // MUST DELETE old root
    try executeSyscall("unmount old_root", linux.umount2, .{ "/old_root", linux.MNT.DETACH });

    try executeSyscall("delete old_root", linux.rmdir, .{"/old_root"});

    // Mount proc
    try executeSyscall("mount proc", linux.mount, .{ "proc", "/proc", "proc", 0, 0 });

    const exec_path = argv[0] orelse return SyscallError.General;
    const envp = [_:null]?[*:0]const u8{ "PATH=/usr/bin:/bin", null };
    try executeSyscall("execve", linux.execve, .{ exec_path, argv, &envp });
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
