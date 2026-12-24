// Package markertest gives the package store tests two mounts of one network
// directory, as two nodes would have.
package markertest

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// .github/workflows/package-storage.yml mounts one directory at both paths.
const (
	firstMount  = "/mnt/node-a"
	secondMount = "/mnt/node-b"
)

// nfsMagic is the file system type statfs reports for NFS on Linux.
const nfsMagic = 0x6969

// NetworkStores creates name on the shared directory and returns its path
// through each mount. It skips a machine with neither mount point, and fails
// one with a single mount point, or whose mounts are local or are the same
// mount: none of those would prove anything about a network file system.
func NetworkStores(t testing.TB, name string) (string, string) {
	t.Helper()
	_, firstErr := os.Stat(firstMount)
	_, secondErr := os.Stat(secondMount)
	if errors.Is(firstErr, fs.ErrNotExist) && errors.Is(secondErr, fs.ErrNotExist) {
		t.Skip("needs two network mounts of one directory; .github/workflows/package-storage.yml provides them")
	}
	var mounts [2]os.FileInfo
	for index, root := range [2]string{firstMount, secondMount} {
		var system syscall.Statfs_t
		if err := syscall.Statfs(root, &system); err != nil {
			t.Fatalf("read the file system of mount %d: %v", index, err)
		}
		if system.Type != nfsMagic {
			t.Fatalf("mount %d has file system type %#x, want NFS", index, system.Type)
		}
		info, err := os.Stat(root)
		if err != nil {
			t.Fatal(err)
		}
		mounts[index] = info
	}
	if os.SameFile(mounts[0], mounts[1]) {
		t.Fatal("both paths are one mount, so they share one client cache")
	}
	first, second := filepath.Join(firstMount, name), filepath.Join(secondMount, name)
	if err := os.Mkdir(first, 0o700); err != nil {
		t.Fatal(err)
	}
	return first, second
}
