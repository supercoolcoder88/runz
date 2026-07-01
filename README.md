# TODO
11. Child optionally mounts container filesystems:

  mkdir("/proc")
  mount("proc", "/proc", "proc", 0, NULL)

  Your README has /proc as the next separate step, but
  with pivot_root you’ll usually do it shortly after the
  pivot.

  12. Child executes the requested command:

  execve(command, argv, envp)

  For Alpine, command might be:

  /bin/sh

  13. Parent waits for the child:

  waitpid(child_pid)

  14. Parent forwards the child exit status:

  exit(child_exit_code)
Mount /proc
PID namespace + PID 1 reaping
UTS namespace + hostname + IPC namespace (cheap, bundle them)
User namespace
cgroups
Network namespace + loopback
veth + bridge + NAT
Runtime state (container ID, ps, stop, logs)
OCI image support Development Order

# Done
CLI skeleton + spawn child process + forward exit code
