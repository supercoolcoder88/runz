const std = @import("std");
const print = std.debug.print;
const linux = std.os.linux;
const AT_FDCWD = -100;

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

    const mkdir_rc = linux.mkdir("./rootfs/old_root", 0o755);
    const mkdir_errno = linux.errno(mkdir_rc);
    if (mkdir_errno != .SUCCESS and mkdir_errno != .EXIST) {
        return syscallError("mkdir old root", .{}, mkdir_errno);
    }

    // Unshare PID namespace, the child process will run as PID 1
    try executeSyscall("unshare pid", linux.unshare, .{linux.CLONE.NEWPID});

    const fork_rc = linux.fork();
    if (linux.errno(fork_rc) != .SUCCESS) {
        print("fork failed", .{});
        return;
    }

    if (fork_rc == 0) {
        // Child process
        try runChild(argv);
    } else {
        // Parent process
        const pid: linux.pid_t = @intCast(fork_rc);

        try setupCgroup(allocator, pid);

        var child_status: u32 = 0;
        try executeSyscall("waitpid", linux.waitpid, .{ pid, &child_status, 0 });
        _ = linux.rmdir("/sys/fs/cgroup/runz/container");
        linux.exit(@intCast((child_status >> 8) & 0xff)); // NOTE: This is a bitwise math
    }
}

const SyscallError = error{
    General,
    UnshareFailed,
    MountFailed,
    PivotRootFailed,
};

fn setupCgroup(allocator: std.mem.Allocator, pid: linux.pid_t) SyscallError!void {
    const cgroup_root_rc = linux.mkdir("/sys/fs/cgroup/runz", 0o755);
    const cgroup_root_errno = linux.errno(cgroup_root_rc);
    if (cgroup_root_errno != .SUCCESS and cgroup_root_errno != .EXIST) {
        return syscallError("mkdir cgroup root", .{}, cgroup_root_errno);
    }

    const subtree_control_fd_rc = linux.openat(AT_FDCWD, "/sys/fs/cgroup/runz/cgroup.subtree_control", .{ .ACCMODE = .WRONLY }, 0);
    if (linux.errno(subtree_control_fd_rc) != .SUCCESS) {
        return syscallError("open cgroup.subtree_control", .{}, linux.errno(subtree_control_fd_rc));
    }
    const subtree_control_fd: i32 = @intCast(subtree_control_fd_rc);
    defer _ = linux.close(subtree_control_fd);

    const controllers = "+cpu +memory\n";
    const controllers_write_rc = linux.write(subtree_control_fd, controllers.ptr, controllers.len);
    if (linux.errno(controllers_write_rc) != .SUCCESS) {
        return syscallError("write cgroup.subtree_control", .{}, linux.errno(controllers_write_rc));
    }

    const cgroup_rc = linux.mkdir("/sys/fs/cgroup/runz/container", 0o755);
    const cgroup_errno = linux.errno(cgroup_rc);
    if (cgroup_errno != .SUCCESS and cgroup_errno != .EXIST) {
        return syscallError("mkdir cgroup", .{}, cgroup_errno);
    }

    const memory_fd_rc = linux.openat(AT_FDCWD, "/sys/fs/cgroup/runz/container/memory.max", .{ .ACCMODE = .WRONLY }, 0);
    if (linux.errno(memory_fd_rc) != .SUCCESS) {
        return syscallError("open memory.max", .{}, linux.errno(memory_fd_rc));
    }
    const memory_fd: i32 = @intCast(memory_fd_rc);
    defer _ = linux.close(memory_fd);

    const memory_limit = "67108864\n";
    const memory_write_rc = linux.write(memory_fd, memory_limit.ptr, memory_limit.len);
    if (linux.errno(memory_write_rc) != .SUCCESS) {
        return syscallError("write memory.max", .{}, linux.errno(memory_write_rc));
    }

    const cpu_fd_rc = linux.openat(AT_FDCWD, "/sys/fs/cgroup/runz/container/cpu.max", .{ .ACCMODE = .WRONLY }, 0);
    if (linux.errno(cpu_fd_rc) != .SUCCESS) {
        return syscallError("open cpu.max", .{}, linux.errno(cpu_fd_rc));
    }
    const cpu_fd: i32 = @intCast(cpu_fd_rc);
    defer _ = linux.close(cpu_fd);

    const cpu_limit = "50000 100000\n";
    const cpu_write_rc = linux.write(cpu_fd, cpu_limit.ptr, cpu_limit.len);
    if (linux.errno(cpu_write_rc) != .SUCCESS) {
        return syscallError("write cpu.max", .{}, linux.errno(cpu_write_rc));
    }

    const cgroup_procs_fd_rc = linux.openat(AT_FDCWD, "/sys/fs/cgroup/runz/container/cgroup.procs", .{ .ACCMODE = .WRONLY }, 0);
    if (linux.errno(cgroup_procs_fd_rc) != .SUCCESS) {
        return syscallError("open cgroup.procs", .{}, linux.errno(cgroup_procs_fd_rc));
    }
    const cgroup_procs_fd: i32 = @intCast(cgroup_procs_fd_rc);
    defer _ = linux.close(cgroup_procs_fd);

    const pid_text = std.fmt.allocPrint(allocator, "{d}\n", .{pid}) catch return SyscallError.General;
    defer allocator.free(pid_text);

    const cgroup_procs_write_rc = linux.write(cgroup_procs_fd, pid_text.ptr, pid_text.len);
    if (linux.errno(cgroup_procs_write_rc) != .SUCCESS) {
        return syscallError("write cgroup.procs", .{}, linux.errno(cgroup_procs_write_rc));
    }
}

fn runChild(argv: [*:null]const ?[*:0]const u8) SyscallError!void {
    try setupNetworkNamespace();
    try setupMountNamespace();
    try setupUTSNamespace();

    const exec_path = argv[0] orelse return SyscallError.General;
    const envp = [_:null]?[*:0]const u8{ "PATH=/usr/bin:/bin", null };

    // Fork again for PID reaping
    const exec_process = linux.fork();
    if (linux.errno(exec_process) != .SUCCESS) {
        return syscallError("fork exec process", .{}, linux.errno(exec_process));
    }

    if (exec_process == 0) {
        try executeSyscall("execve", linux.execve, .{ exec_path, argv, &envp });
    } else {
        const command_pid: linux.pid_t = @intCast(exec_process);
        var command_status: u32 = 0;

        // Reaps children as they exit
        while (true) {
            var status: u32 = 0;
            const wait_rc = linux.waitpid(-1, &status, 0);
            const wait_errno = linux.errno(wait_rc);

            if (wait_errno != .SUCCESS) {
                return syscallError("waitpid", .{}, wait_errno);
            }

            const reaped_pid: linux.pid_t = @intCast(wait_rc);
            if (reaped_pid == command_pid) {
                command_status = status;
                break;
            }
        }

        // Reap any remaining children that may have not been cleaned up
        while (true) {
            var status: u32 = 0;
            const wait_rc = linux.waitpid(-1, &status, linux.W.NOHANG);
            const wait_errno = linux.errno(wait_rc);

            if (wait_errno == .CHILD) break;

            if (wait_errno != .SUCCESS) {
                return syscallError("waitpid reap", .{}, wait_errno);
            }

            if (wait_rc == 0) break;
        }

        // Exit code behaviour
        if (linux.W.IFEXITED(command_status)) {
            linux.exit(linux.W.EXITSTATUS(command_status));
        }

        if (linux.W.IFSIGNALED(command_status)) {
            linux.exit(128 + @as(i32, @intCast(@intFromEnum(linux.W.TERMSIG(command_status)))));
        }

        linux.exit(1);
    }
}

/// Gives the container its own network stack.
fn setupNetworkNamespace() SyscallError!void {
    try executeSyscall("unshare net", linux.unshare, .{linux.CLONE.NEWNET});
}

/// Unshares mount namespace and mounts a new directory with Alpine rootfs
fn setupMountNamespace() SyscallError!void {
    try executeSyscall("unshare", linux.unshare, .{linux.CLONE.NEWNS});

    try executeSyscall("mount private", linux.mount, .{ null, "/", null, linux.MS.PRIVATE | linux.MS.REC, 0 });

    try executeSyscall("mount", linux.mount, .{ "./rootfs", "./mount_point", null, linux.MS.BIND | linux.MS.REC, 0 });

    try executeSyscall("pivot_root", linux.pivot_root, .{ "./mount_point", "./mount_point/old_root" });

    try executeSyscall("chdir", linux.chdir, .{"/"});

    // MUST DELETE old root
    try executeSyscall("unmount old_root", linux.umount2, .{ "/old_root", linux.MNT.DETACH });

    try executeSyscall("delete old_root", linux.rmdir, .{"/old_root"});

    // Mount proc
    try executeSyscall("mount proc", linux.mount, .{ "proc", "/proc", "proc", linux.MS.NOSUID | linux.MS.NOEXEC | linux.MS.NODEV, 0 });
}

/// Setups a new UTS namespace
fn setupUTSNamespace() SyscallError!void {
    try executeSyscall("unshare uts", linux.unshare, .{linux.CLONE.NEWUTS | linux.CLONE.NEWIPC});
    const name: []const u8 = "runz";

    try executeSyscall("sethostname", linux.syscall2, .{ .sethostname, @intFromPtr(name.ptr), name.len });
}

fn executeSyscall(name: []const u8, func: anytype, args: anytype) SyscallError!void {
    const rc: usize = @call(.auto, func, args);
    const status = linux.errno(rc);

    if (status != .SUCCESS) {
        return syscallError("{s}", .{name}, status);
    }

    return;
}

fn syscallError(comptime context_fmt: []const u8, context_args: anytype, err: anytype) SyscallError {
    print(context_fmt ++ " failed: errno={s} ({d})\n", context_args ++ .{
        @tagName(err),
        @intFromEnum(err),
    });
    return SyscallError.General;
}
