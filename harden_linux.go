package main

import "syscall"

// harden makes this process non-dumpable: other processes of the same user
// can no longer attach to it or read its memory through /proc, and it leaves
// no core dump. The keys it holds are then out of reach of anything short of
// root.
func harden() {
	const prSetDumpable = 4
	syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
}
