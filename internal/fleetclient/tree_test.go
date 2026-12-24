package fleetclient

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

func TestExportReportsExistingDestination(t *testing.T) {
	_, err := acquireTree(t.TempDir(), true, rootHooks{})
	if err == nil || err.Error() != "export destination already exists; choose a new --tree" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestExportReportsIncompleteTree(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "resources"), []byte("occupied"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	err = writeExportFiles(root, []fleetconfig.TransportFile{{Path: "resources/static-groups/a.json", ContentBase64: "e30="}})
	if err == nil || err.Error() != "export incomplete; partial tree retained, use a new --tree" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReadTreeRefusesSymlinks(t *testing.T) {
	d := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(d, "resources")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadTree(d); err == nil {
		t.Fatal("accepted symlink")
	}
}

type changingFile struct {
	*os.File
	changed      bool
	originalTime time.Time
}

func (f *changingFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	if !f.changed {
		f.changed = true
		if _, e := f.WriteAt([]byte("changed"), 0); e != nil {
			return n, e
		}
		if e := os.Chtimes(f.Name(), f.originalTime, f.originalTime); e != nil {
			return n, e
		}
	}
	return n, err
}
func TestChangedDuringReadRefused(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "changing")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err = f.WriteString("initial"); err != nil {
		t.Fatal(err)
	}
	before, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err = readStable(&changingFile{File: f, originalTime: before.ModTime()}, before, 100); err == nil {
		t.Fatal("accepted file modified during read")
	}
}
