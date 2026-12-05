package agent

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// The kernel's key management calls, from linux/keyctl.h.
const (
	keyctlRead       = 11
	keyctlInvalidate = 21
)

// threadKeyring is KEY_SPEC_THREAD_KEYRING. A keyring belongs to the thread
// that made it, and Go runs goroutines on whichever thread is free, so every
// call goes through one goroutine locked to its own thread: only that thread
// can read the keys, and they go when the agent does.
var threadKeyring int32 = -1

var (
	keyringStart sync.Once
	keyringCalls chan func()
)

func onKeyringThread(f func()) {
	keyringStart.Do(func() {
		keyringCalls = make(chan func())
		go func() {
			runtime.LockOSThread()
			for call := range keyringCalls {
				call()
			}
		}()
	})
	done := make(chan struct{})
	keyringCalls <- func() { f(); close(done) }
	<-done
}

var keyCount atomic.Uint64

func keyringAdd(payload []byte) (int32, error) {
	if len(payload) == 0 {
		return 0, fmt.Errorf("nothing to store")
	}
	kind := []byte("user\x00")
	desc := []byte(fmt.Sprintf("kpass:%d\x00", keyCount.Add(1)))
	var id uintptr
	var errno syscall.Errno
	onKeyringThread(func() {
		id, _, errno = syscall.Syscall6(syscall.SYS_ADD_KEY,
			uintptr(unsafe.Pointer(&kind[0])), uintptr(unsafe.Pointer(&desc[0])),
			uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
			uintptr(threadKeyring), 0)
	})
	if errno != 0 {
		return 0, errno
	}
	return int32(id), nil
}

func keyringRead(id int32) ([]byte, error) {
	var buf []byte
	var err error
	onKeyringThread(func() {
		size, _, errno := syscall.Syscall6(syscall.SYS_KEYCTL, keyctlRead, uintptr(id), 0, 0, 0, 0)
		if errno != 0 {
			err = errno
			return
		}
		buf = make([]byte, max(size, 1))
		n, _, errno := syscall.Syscall6(syscall.SYS_KEYCTL, keyctlRead, uintptr(id),
			uintptr(unsafe.Pointer(&buf[0])), size, 0, 0)
		if errno != 0 {
			clear(buf)
			buf, err = nil, errno
			return
		}
		buf = buf[:min(n, size)]
	})
	return buf, err
}

func keyringDrop(id int32) {
	onKeyringThread(func() {
		syscall.Syscall(syscall.SYS_KEYCTL, keyctlInvalidate, uintptr(id), 0)
	})
}
