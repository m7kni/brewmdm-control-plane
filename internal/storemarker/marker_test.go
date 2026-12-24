package storemarker_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
)

func openMarker(t *testing.T) (storemarker.Marker, string) {
	t.Helper()
	directory := t.TempDir()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return storemarker.New(root), directory
}

func TestMarkerIsOneOwnerReadOnlyFileThatCanBeReplaced(t *testing.T) {
	t.Parallel()
	marker, directory := openMarker(t)
	if id, found, err := marker.Read(); err != nil || found || id != uuid.Nil {
		t.Fatalf("Read() of an empty directory = %s, %v, %v; want absent", id, found, err)
	}
	for _, id := range []uuid.UUID{uuid.New(), uuid.New()} {
		if err := marker.Write(id); err != nil {
			t.Fatalf("Write() error = %v", err)
		}
		if stored, found, err := marker.Read(); err != nil || !found || stored != id {
			t.Fatalf("Read() = %s, %v, %v; want %s", stored, found, err, id)
		}
		entries, err := os.ReadDir(directory)
		if err != nil || len(entries) != 1 || entries[0].Name() != ".brewmdm-store-id" {
			t.Fatalf("directory = %v, %v; want the marker alone", entries, err)
		}
		if info, err := entries[0].Info(); err != nil || info.Mode() != 0o400 {
			t.Fatalf("marker = %v, %v; want mode 0400", info, err)
		}
	}
}

func TestAMarkerThatCannotBeTrustedReadsAsAbsent(t *testing.T) {
	t.Parallel()
	valid := uuid.New().String() + "\n"
	for name, place := range map[string]func(path string) error{
		"empty": func(path string) error { return os.WriteFile(path, nil, 0o400) },
		"not an identity": func(path string) error {
			return os.WriteFile(path, []byte("0123456789abcdef0123456789abcdef0123\n"), 0o400)
		},
		"nil identity": func(path string) error { return os.WriteFile(path, []byte(uuid.Nil.String()+"\n"), 0o400) },
		"no line end":  func(path string) error { return os.WriteFile(path, []byte(valid[:36]+" "), 0o400) },
		"writable":     func(path string) error { return os.WriteFile(path, []byte(valid), 0o600) },
		"symlink": func(path string) error {
			if err := os.WriteFile(path+"-target", []byte(valid), 0o400); err != nil {
				return err
			}
			return os.Symlink(filepath.Base(path)+"-target", path)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			marker, directory := openMarker(t)
			path := filepath.Join(directory, storemarker.Name)
			if err := place(path); err != nil {
				t.Fatal(err)
			}
			if id, found, err := marker.Read(); err != nil || found {
				t.Fatalf("Read() = %s, %v, %v; want absent", id, found, err)
			}
			id := uuid.New()
			if err := marker.Write(id); err != nil {
				t.Fatalf("Write() over it = %v", err)
			}
			if stored, found, err := marker.Read(); err != nil || !found || stored != id {
				t.Fatalf("Read() after Write() = %s, %v, %v; want %s", stored, found, err, id)
			}
		})
	}
}

func TestMarkerReportsAnUnusableDirectory(t *testing.T) {
	t.Parallel()
	marker, directory := openMarker(t)
	// A directory in the marker's place cannot be replaced by a file.
	if err := os.MkdirAll(filepath.Join(directory, storemarker.Name, "kept"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := marker.Write(uuid.New()); !errors.Is(err, storemarker.ErrUnavailable) {
		t.Fatalf("Write() = %v, want ErrUnavailable", err)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 1 {
		t.Fatalf("a failed Write() left %v, %v; want no temporary file", entries, err)
	}
	if _, _, err := (storemarker.Marker{}).Read(); !errors.Is(err, storemarker.ErrUnavailable) {
		t.Fatalf("Read() without a directory = %v, want ErrUnavailable", err)
	}
}
