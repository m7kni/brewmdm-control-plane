package mirrormaterializer

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

func onlineFD(dir *os.File) int {
	return int(dir.Fd()) // #nosec G115 -- these are open Unix directory descriptors.
}

func openOnlineDirectory(dir *os.File, component string) (*os.File, error) {
	fd, err := unix.Openat(onlineFD(dir), component, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), component), nil
}

func outsideOfflineRoot(dir *os.File) bool {
	var stat unix.Stat_t
	return errors.Is(unix.Fstatat(onlineFD(dir), importWorkspace, &stat, unix.AT_SYMLINK_NOFOLLOW), os.ErrNotExist)
}

// Walk the configured root's physical ancestors, not its option string. The
// held root may itself have been opened through an operator-supplied alias.
// Custody requires ordinary local directory ancestry, without mount aliases
// or an independent writer moving roots or their reservation while in use.
func outsideOfflineAncestors(root *os.File) bool {
	dir, err := openOnlineDirectory(root, ".")
	if err != nil {
		return false
	}
	for {
		if !outsideOfflineRoot(dir) {
			closeQuietly(dir)
			return false
		}
		parent, err := openOnlineDirectory(dir, "..")
		if err != nil {
			closeQuietly(dir)
			return false
		}
		current, currentErr := dir.Stat()
		closeQuietly(dir)
		above, parentErr := parent.Stat()
		if currentErr != nil || parentErr != nil {
			closeQuietly(parent)
			return false
		}
		if os.SameFile(current, above) {
			closeQuietly(parent)
			return true
		}
		dir = parent
	}
}

// From the checked root, hold each existing directory before looking at its
// child. Never follow a target path alias or enter an offline root discovered
// below the online root. Use the returned descriptor for the actual write.
func onlineDestination(root *os.File, relative string) (*os.File, string, error) {
	if !safeRelativePath(relative) || !outsideOfflineAncestors(root) {
		return nil, "", errRefused
	}
	parts := strings.Split(relative, "/")
	dir, err := openOnlineDirectory(root, ".")
	if err != nil {
		return nil, "", err
	}
	for _, part := range parts[:len(parts)-1] {
		child, err := ensureOnlineDirectory(dir, part, 0o755)
		closeQuietly(dir)
		if err != nil {
			return nil, "", err
		}
		dir = child
	}
	if !outsideOfflineRoot(dir) {
		closeQuietly(dir)
		return nil, "", errRefused
	}
	return dir, parts[len(parts)-1], nil
}

func ensureOnlineDirectory(parent *os.File, part string, mode uint32) (*os.File, error) {
	if !outsideOfflineRoot(parent) {
		return nil, errRefused
	}
	if err := unix.Mkdirat(onlineFD(parent), part, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return openOnlineDirectory(parent, part)
}
