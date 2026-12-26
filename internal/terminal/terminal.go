//go:build unix

// Package terminal checks whether local operator prompts are interactive.
package terminal

import (
	"os"
	"syscall"
	"unsafe"
)

// Is reports whether v is a file connected to a terminal.
// A character device check alone accepts /dev/null. Query the terminal
// driver without changing its state. Keep the descriptor open during ioctl.
func Is(out any) bool {
	f, ok := out.(*os.File)
	if !ok || f == nil {
		return false
	}
	conn, err := f.SyscallConn()
	if err != nil {
		return false
	}
	var terminal bool
	err = conn.Control(func(fd uintptr) {
		// struct winsize has four unsigned short fields on Linux and BSD.
		var size [4]uint16
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&size))) // #nosec G103 -- ioctl writes one winsize synchronously into this fixed-size buffer.
		terminal = errno == 0
	})
	return err == nil && terminal
}
