package fleetclient

import (
	"io/fs"
	"os"
	"syscall"
)

func trustedExportDirectory(_ *os.Root, info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || (stat.Uid != 0 && int64(stat.Uid) != int64(os.Geteuid())) {
		return false
	}
	// Linux POSIX ACL write permissions for named users/groups are bounded by
	// the group mask represented in mode bits. Sticky directories protect each
	// root/euid-owned next component against rename by other users.
	return info.Mode().Perm()&0022 == 0 || info.Mode()&os.ModeSticky != 0
}
