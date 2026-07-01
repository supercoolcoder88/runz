CLI skeleton + spawn child process + forward exit code
Mount namespace + Alpine rootfs + chroot (then pivot_root)
Mount /proc
PID namespace + PID 1 reaping
UTS namespace + hostname + IPC namespace (cheap, bundle them)
User namespace
cgroups
Network namespace + loopback
veth + bridge + NAT
Runtime state (container ID, ps, stop, logs)
OCI image support Development Order
