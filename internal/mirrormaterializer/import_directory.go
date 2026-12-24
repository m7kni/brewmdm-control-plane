//go:build linux || darwin

package mirrormaterializer

import (
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	importLockFile       = "lock"
	importDirectoryFlags = unix.O_RDONLY | unix.O_DIRECTORY
	importPrivateMode    = 0o700
	importServedMode     = 0o755
)

func importFD(file *os.File) int {
	return int(file.Fd()) // #nosec G115 -- all handles here came from unix calls returning int descriptors.
}

func importComponent(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00")
}

// Each lookup takes exactly one component. Neither directory opens nor file
// opens follow links. The returned file owns its descriptor until Close.
func importOpenAt(parent *os.File, name string, flags int, mode uint32) (*os.File, error) {
	if !importComponent(name) {
		return nil, errRefused
	}
	fd, err := unix.Openat(importFD(parent), name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func importDirectoryAt(parent *os.File, name string) (*os.File, error) {
	return importOpenAt(parent, name, importDirectoryFlags, 0)
}

// The operator supplies a real absolute path with no symlink components. Start
// at / and hold each directory while opening its child.
func openImportDirectory(name string) (*os.File, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name || name == "/" {
		return nil, errRefused
	}
	fd, err := unix.Open("/", importDirectoryFlags|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), "/")
	for part := range strings.SplitSeq(strings.TrimPrefix(name, "/"), "/") {
		next, err := importDirectoryAt(dir, part)
		closeQuietly(dir)
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

func createPrivateImportDirectory(parent *os.File, name string) (_ *os.File, result error) {
	if !importComponent(name) {
		return nil, errRefused
	}
	if err := unix.Mkdirat(importFD(parent), name, importPrivateMode); err != nil {
		return nil, err
	}
	var entry unix.Stat_t
	if err := unix.Fstatat(importFD(parent), name, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, err
	}
	if !ownedImportDirectoryStat(entry, parent) {
		return nil, errRefused
	}
	// The caller cannot clean up until it has the descriptor. Restrictive
	// modes can prevent that open, so remove only our empty directory by
	// rechecking its identity without opening it or widening its mode.
	defer func() {
		if result == nil {
			return
		}
		var current unix.Stat_t
		if unix.Fstatat(importFD(parent), name, &current, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			current.Dev == entry.Dev && current.Ino == entry.Ino && ownedImportDirectoryStat(current, parent) {
			_ = unix.Unlinkat(importFD(parent), name, unix.AT_REMOVEDIR)
		}
	}()
	dir, err := importDirectoryAt(parent, name)
	if err != nil {
		return nil, err
	}
	stat, err := importStat(dir)
	if err != nil || entry.Dev != stat.Dev || entry.Ino != stat.Ino ||
		!ownedImportDirectoryStat(stat, parent) || stat.Mode&0o777 != importPrivateMode {
		closeQuietly(dir)
		return nil, errRefused
	}
	return dir, nil
}

// Only a directory just created inside the private staging tree may acquire
// served permissions. An existing entry never reaches Chmod.
func createServedImportDirectory(parent *os.File, name string) (*os.File, error) {
	dir, err := createPrivateImportDirectory(parent, name)
	if err != nil {
		return nil, err
	}
	if dir.Chmod(importServedMode) != nil || !servedImportDirectory(dir, parent) {
		closeQuietly(dir)
		return nil, errRefused
	}
	return dir, nil
}

func openImportRegular(parent *os.File, name string) (*os.File, unix.Stat_t, error) {
	var before unix.Stat_t
	if !importComponent(name) {
		return nil, before, errRefused
	}
	if err := unix.Fstatat(importFD(parent), name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, before, err
	}
	if before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, before, errRefused
	}
	file, err := importOpenAt(parent, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, before, err
	}
	after, err := importStat(file)
	if err != nil || after.Mode&unix.S_IFMT != unix.S_IFREG || before.Dev != after.Dev || before.Ino != after.Ino {
		closeQuietly(file)
		return nil, after, errRefused
	}
	return file, after, nil
}

func openImportLock(workspace *os.File) (*os.File, error) {
	file, stat, err := openImportRegular(workspace, importLockFile)
	if err != nil {
		return nil, errRefused
	}
	parent, err := importStat(workspace)
	if err != nil || stat.Dev != parent.Dev || int64(stat.Uid) != int64(os.Geteuid()) || stat.Nlink != 1 || stat.Mode&0o777 != 0o600 {
		closeQuietly(file)
		return nil, errRefused
	}
	return file, nil
}

func lockImportWorkspace(workspace *os.File) (*os.File, error) {
	lock, err := openImportLock(workspace)
	if err != nil {
		return nil, err
	}
	// Fail closed if another writer owns the lock or the filesystem cannot
	// lock it. Closing the descriptor releases it; the name is never removed.
	if unix.Flock(importFD(lock), unix.LOCK_EX|unix.LOCK_NB) != nil || !sameImportLock(workspace, lock) {
		closeQuietly(lock)
		return nil, errRefused
	}
	return lock, nil
}

func sameImportLock(workspace, lock *os.File) bool {
	current, err := openImportLock(workspace)
	if err != nil {
		return false
	}
	defer closeQuietly(current)
	return sameImportIdentity(current, lock)
}

// Link only importer-created, already verified scratch bytes. Opening each
// target directory separately also rejects aliased parent names.
func linkImportObject(objects, generation *os.File, relative, digest string) error {
	if !safeRelativePath(relative) || path.Clean(relative) != relative {
		return errRefused
	}
	return linkImportPath(objects, generation, relative, digest)
}

func linkImportPath(objects, dir *os.File, relative, digest string) error {
	name, rest, hasParent := strings.Cut(relative, "/")
	if !hasParent {
		return unix.Linkat(importFD(objects), digest, importFD(dir), name, 0)
	}
	child, err := createServedImportDirectory(dir, name)
	if errors.Is(err, os.ErrExist) {
		child, err = exactImportDirectoryAt(dir, name)
		if err == nil && !servedImportDirectory(child, dir) {
			closeQuietly(child)
			return errRefused
		}
	}
	if err != nil {
		return err
	}
	defer closeQuietly(child)
	return linkImportPath(objects, child, rest, digest)
}

func importStat(file *os.File) (unix.Stat_t, error) {
	var stat unix.Stat_t
	err := unix.Fstat(importFD(file), &stat)
	return stat, err
}

func sameImportIdentity(a, b *os.File) bool {
	first, err := importStat(a)
	second, err2 := importStat(b)
	return err == nil && err2 == nil && first.Dev == second.Dev && first.Ino == second.Ino
}

func ownedImportDirectory(file, root *os.File, private bool) bool {
	stat, err := importStat(file)
	return err == nil && ownedImportDirectoryStat(stat, root) && (!private || stat.Mode&0o777 == importPrivateMode)
}

func ownedImportDirectoryStat(stat unix.Stat_t, root *os.File) bool {
	base, err := importStat(root)
	return err == nil && stat.Mode&unix.S_IFMT == unix.S_IFDIR && stat.Dev == base.Dev &&
		int64(stat.Uid) == int64(os.Geteuid()) && stat.Mode&0o022 == 0
}

func servedImportDirectory(file, root *os.File) bool {
	stat, err := importStat(file)
	return err == nil && ownedImportDirectoryStat(stat, root) && stat.Mode&0o7777 == importServedMode
}

// A fresh directory description gives each scan its own cursor, while keeping
// the scan on the already opened inode.
func importNamesReader(dir *os.File) (*os.File, error) {
	fd, err := unix.Openat(importFD(dir), ".", importDirectoryFlags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "."), nil
}

func exactImportDirectoryAt(parent *os.File, name string) (*os.File, error) {
	reader, err := importNamesReader(parent)
	if err != nil {
		return nil, err
	}
	defer closeQuietly(reader)
	for {
		entries, err := reader.Readdirnames(1)
		if errors.Is(err, io.EOF) {
			return nil, os.ErrNotExist
		}
		if err != nil {
			return nil, err
		}
		if entries[0] == name {
			return importDirectoryAt(parent, name)
		}
	}
}

func sameImportDirectoryAt(parent *os.File, name string, expected *os.File) bool {
	opened, err := exactImportDirectoryAt(parent, name)
	if err != nil {
		return false
	}
	defer closeQuietly(opened)
	return sameImportIdentity(opened, expected)
}

// Only the importer-created private scratch tree is eligible for cleanup.
// Callers must provide its held directory and the held private parent; never
// call this on the served root or on a published generation.
func discardImportScratch(parent *os.File, name string, scratch *os.File) error {
	if !sameImportDirectoryAt(parent, name, scratch) {
		return errRefused
	}
	if err := emptyImportScratch(scratch); err != nil {
		return err
	}
	return unix.Unlinkat(importFD(parent), name, unix.AT_REMOVEDIR)
}

func emptyImportScratch(dir *os.File) error {
	reader, err := importNamesReader(dir)
	if err != nil {
		return err
	}
	defer closeQuietly(reader)
	entries, err := reader.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			child, err := importDirectoryAt(dir, entry.Name())
			if err != nil {
				return err
			}
			if !ownedImportDirectory(child, dir, false) {
				closeQuietly(child)
				return errRefused
			}
			err = emptyImportScratch(child)
			closeQuietly(child)
			if err != nil {
				return err
			}
			if err := unix.Unlinkat(importFD(dir), entry.Name(), unix.AT_REMOVEDIR); err != nil {
				return err
			}
		} else if err := unix.Unlinkat(importFD(dir), entry.Name(), 0); err != nil {
			return err
		}
	}
	return nil
}
