package mirrormaterializer

import (
	"os"

	"golang.org/x/sys/unix"
)

func importLocalFilesystem(dir *os.File) bool {
	var stat unix.Statfs_t
	if unix.Fstatfs(importFD(dir), &stat) != nil {
		return false
	}
	// Linux exposes Type as a signed 32-bit field on some architectures.
	// Preserve the full field and accept both encodings of the Btrfs magic.
	const signedBtrfsMagic = unix.BTRFS_SUPER_MAGIC - (1 << 32)
	switch int64(stat.Type) {
	case unix.EXT4_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, signedBtrfsMagic, unix.XFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC:
		return true
	default:
		return false
	}
}

func publishImportDirectory(source *os.File, from string, target *os.File, to string) error {
	return unix.Renameat2(importFD(source), from, importFD(target), to, unix.RENAME_NOREPLACE)
}
