package mirrormaterializer

import (
	"os"

	"golang.org/x/sys/unix"
)

func importLocalFilesystem(dir *os.File) bool {
	var stat unix.Statfs_t
	return unix.Fstatfs(importFD(dir), &stat) == nil && stat.Flags&unix.MNT_LOCAL != 0
}

func publishImportDirectory(source *os.File, from string, target *os.File, to string) error {
	return unix.RenameatxNp(importFD(source), from, importFD(target), to, unix.RENAME_EXCL)
}
