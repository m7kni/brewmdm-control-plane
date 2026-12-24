package fleetclient

import (
	"io/fs"
	"syscall"
)

// Change time is kernel-maintained: an in-place rewrite remains visible even
// when a writer restores the original size and modification time.
func sameChangeTime(a, b fs.FileInfo) bool {
	first, ok := a.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	second, ok := b.Sys().(*syscall.Stat_t)
	return ok && first.Ctimespec == second.Ctimespec
}
