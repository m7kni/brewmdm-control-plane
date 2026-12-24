package fleetclient

import (
	"io/fs"
	"syscall"
)

func sameChangeTime(a, b fs.FileInfo) bool {
	first, ok := a.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	second, ok := b.Sys().(*syscall.Stat_t)
	return ok && first.Ctim == second.Ctim
}
