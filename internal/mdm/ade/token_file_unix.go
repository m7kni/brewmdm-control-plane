//go:build darwin || linux

package ade

import (
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Every component is resolved relative to an already opened directory descriptor.
// O_NOFOLLOW is enforced by the kernel during resolution, including under rename
// races; neither a preflight Lstat nor an ordinary pathname Open is authoritative.
func openPrivate(path string) (*os.File, error) {
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK
		if i < len(parts)-1 {
			flags |= unix.O_DIRECTORY
		}
		next, openErr := unix.Openat(fd, part, flags, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return nil, io.ErrUnexpectedEOF
		}
		fd = next
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || (i < len(parts)-1 && st.Mode&unix.S_IFMT != unix.S_IFDIR) {
			_ = unix.Close(fd)
			return nil, io.ErrUnexpectedEOF
		}
		if i == len(parts)-1 && (st.Mode&unix.S_IFMT != unix.S_IFREG || int64(st.Uid) != int64(os.Geteuid()) || st.Mode&0077 != 0) {
			_ = unix.Close(fd)
			return nil, io.ErrUnexpectedEOF
		}
	}
	return os.NewFile(uintptr(fd), "ADE private file"), nil
}
