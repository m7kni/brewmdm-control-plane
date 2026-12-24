package pkgcatalogue

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
)

func TestPublishRequiresDurableReadOnlyObject(t *testing.T) {
	t.Parallel()
	const payload = "inert package bytes"
	digest := sha256.Sum256([]byte(payload))
	name := hex.EncodeToString(digest[:])
	dir := filepath.Join(t.TempDir(), "objects")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	publish := func(t *testing.T, syncFile func(*os.File) error) error {
		t.Helper()
		q, err := store.receive(strings.NewReader(payload), 1024)
		if err != nil {
			t.Fatal(err)
		}
		defer q.discard()
		store.syncFile = syncFile
		defer func() { store.syncFile = (*os.File).Sync }()
		return q.publish()
	}

	t.Run("storage failures keep a safe actionable cause", func(t *testing.T) {
		for _, tc := range []struct {
			fault error
			cause string
		}{
			{syscall.ENOSPC, "no room"}, {syscall.EDQUOT, "no room"}, {syscall.EROFS, "cannot be written"},
		} {
			err := publish(t, func(*os.File) error { return &os.PathError{Op: "sync", Path: "private-directory", Err: tc.fault} })
			if !errors.Is(err, ErrAdmissionUnavailable) || !strings.Contains(err.Error(), tc.cause) || strings.Contains(err.Error(), "private-directory") {
				t.Errorf("sync %v returned %v, want %q without the path", tc.fault, err, tc.cause)
			}
		}
		if _, err := store.receive(iotest.ErrReader(syscall.ENOSPC), 1024); !errors.Is(err, ErrInvalid) {
			t.Errorf("client read failure = %v, want invalid upload", err)
		}
	})

	t.Run("failed file sync cannot publish", func(t *testing.T) {
		err := publish(t, func(file *os.File) error {
			info, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if info.IsDir() || info.Mode().Perm() != 0o400 {
				t.Errorf("first sync mode = %v, want read-only file", info.Mode())
			}
			if _, err := store.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("object visible at first sync: %v, want absent", err)
			}
			return io.ErrUnexpectedEOF
		})
		if !errors.Is(err, ErrAdmissionUnavailable) {
			t.Errorf("publish with failed file sync = %v", err)
		}
		if _, err := store.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("object after failed file sync: %v, want absent", err)
			// Keep the directory-sync checks independent if this case fails.
			if err == nil {
				if err := store.root.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
		}
	})

	t.Run("failed final close cannot publish", func(t *testing.T) {
		err := publish(t, func(file *os.File) error {
			info, err := file.Stat()
			if err != nil || info.IsDir() {
				return err
			}
			// The sync succeeds, but the writer is no longer closable.
			if err := file.Sync(); err != nil {
				t.Fatal(err)
			}
			if err := file.Close(); err != nil {
				t.Fatal(err)
			}
			return nil
		})
		if !errors.Is(err, ErrAdmissionUnavailable) {
			t.Errorf("publish with failed final close = %v", err)
		}
		if _, err := store.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("object visible after close failed: %v", err)
			if err == nil {
				if err := store.root.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
		}
	})

	// Leave a complete inode with a link that has not been synced. The next
	// upload sees the same directory entry a concurrent uploader can observe.
	for _, path := range []string{"new link", "existing link"} {
		t.Run(path, func(t *testing.T) {
			err := publish(t, func(file *os.File) error {
				info, err := file.Stat()
				if err != nil {
					t.Fatal(err)
				}
				if !info.IsDir() {
					return file.Sync()
				}
				object, err := store.root.Lstat(name)
				if err != nil || object.Mode().Perm() != 0o400 {
					t.Errorf("object at directory sync = %v, %v; want read-only", object, err)
				}
				return io.ErrUnexpectedEOF
			})
			if !errors.Is(err, ErrAdmissionUnavailable) {
				t.Fatalf("publish with failed directory sync = %v", err)
			}
		})
	}

	if err := publish(t, (*os.File).Sync); err != nil {
		t.Fatal(err)
	}
	file, err := store.open(t.Context(), digest, int64(len(payload)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if got, err := io.ReadAll(file); err != nil || string(got) != payload {
		t.Fatalf("stored bytes = %q, %v; want %q", got, err, payload)
	}

	if err := file.Chmod(0o600); err != nil {
		t.Fatal(err)
	}
	if err := publish(t, (*os.File).Sync); !errors.Is(err, ErrObjectUnavailable) {
		t.Fatalf("reuse of a writable object = %v, want ErrObjectUnavailable", err)
	}
}
