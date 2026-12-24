package pkgcatalogue

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
)

// Store owns immutable catalogue package bytes beneath one pre-existing
// directory that no other user can write. Objects are named by their SHA-256;
// os.Root pins every later lookup to the opened directory. Uploads stream
// into a private quarantine file in the same directory first, so publishing
// a verified object is a hard link, never a copy or a reassembly.
//
// With a bucket, the bucket holds the packages and the directory is this node's
// own checked copy of the ones it has handled.
type Store struct {
	root     *os.Root
	syncFile func(*os.File) error
	bucket   *packagebucket.Store
	writes   *packagebucket.WriteHealth
}

// NewStore opens rootPath, which must be absolute, clean, a real directory
// and not group or world writable.
func NewStore(rootPath string) (*Store, error) {
	if !filepath.IsAbs(rootPath) || filepath.Clean(rootPath) != rootPath {
		return nil, ErrAdmissionUnavailable
	}
	initial, err := os.Lstat(rootPath)
	if err != nil || !initial.IsDir() || initial.Mode()&os.ModeSymlink != 0 || initial.Mode().Perm()&0o022 != 0 {
		return nil, ErrAdmissionUnavailable
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, ErrAdmissionUnavailable
	}
	directory, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, ErrAdmissionUnavailable
	}
	opened, statErr := directory.Stat()
	closeErr := directory.Close()
	if statErr != nil || closeErr != nil || !os.SameFile(initial, opened) {
		_ = root.Close()
		return nil, ErrAdmissionUnavailable
	}
	return &Store{root: root, syncFile: (*os.File).Sync}, nil
}

// Marker is the identity this store's directory carries.
func (s *Store) Marker() storemarker.Marker {
	if s == nil {
		return storemarker.Marker{}
	}
	return storemarker.New(s.root)
}

// UseBucket keeps the packages in bucket. Call it before the store serves.
func (s *Store) UseBucket(bucket *packagebucket.Store) { s.bucket = bucket }

// WatchWrites reports failures to this node's administrator view.
func (s *Store) WatchWrites(writes *packagebucket.WriteHealth) { s.writes = writes }

func (s *Store) writeFailure(cause error) error {
	err := packagebucket.WriteFailure(ErrAdmissionUnavailable, cause)
	s.writes.Observe(err)
	return err
}

// Identity is the identity of the storage every node must share: the bucket,
// or the directory where there is none.
func (s *Store) Identity() storemarker.Identity {
	if s != nil && s.bucket != nil {
		return s.bucket.Marker()
	}
	return s.Marker()
}

// Close releases the directory handle. A fetch from the bucket can still be
// running for a request that has gone. It then finds the directory closed and
// fails.
func (s *Store) Close() error {
	if s == nil || s.root == nil {
		return nil
	}
	return s.root.Close()
}

// quarantine is one upload held privately until it is verified and published
// or discarded.
type quarantine struct {
	store  *Store
	name   string
	file   *os.File
	size   int64
	digest [sha256.Size]byte
	shared bool
	wrote  bool // published new bytes to the bucket, or to the directory when there is no bucket
}

const packageObjectMode = 0o400

var errTooLarge = errors.New("package exceeds the catalogue size bound")

// receive streams at most limit bytes of source into a new quarantine file,
// computing its size and SHA-256. A larger body is errTooLarge.
func (s *Store) receive(source io.Reader, limit int64) (*quarantine, error) {
	if s == nil || s.root == nil || source == nil || limit <= 0 {
		return nil, ErrAdmissionUnavailable
	}
	q, err := s.quarantine()
	if err != nil {
		return nil, err
	}
	hash := sha256.New()
	destination := &packagebucket.Destination{Writer: q.file}
	count, err := io.Copy(io.MultiWriter(destination, hash), io.LimitReader(source, limit+1))
	if err != nil {
		q.discard()
		if destination.Err != nil {
			return nil, s.writeFailure(destination.Err)
		}
		return nil, ErrInvalid
	}
	if count > limit {
		q.discard()
		return nil, errTooLarge
	}
	if count == 0 {
		q.discard()
		return nil, ErrInvalid
	}
	q.size = count
	copy(q.digest[:], hash.Sum(nil))
	return q, nil
}

func (s *Store) quarantine() (*quarantine, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return nil, ErrAdmissionUnavailable
	}
	name := ".quarantine-" + id.String()
	file, err := s.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, s.writeFailure(err)
	}
	return &quarantine{store: s, name: name, file: file}, nil
}

func (q *quarantine) discard() {
	if q == nil || q.name == "" {
		return
	}
	if q.file != nil {
		_ = q.file.Close()
		q.file = nil
	}
	_ = q.store.root.Remove(q.name)
	q.name = ""
}

// share puts the quarantined bytes in the bucket, where there is one. A caller
// that publishes inside a transaction shares first, so that the transaction
// does not wait for the transfer.
func (q *quarantine) share() error {
	if q.store.bucket == nil || q.shared {
		return nil
	}
	wrote, err := q.store.bucket.PutWithResult(q.digest, q.file, q.size)
	if err != nil {
		return q.store.writeFailure(err)
	}
	q.shared = true
	q.wrote = wrote
	return nil
}

// publish makes the quarantined bytes the immutable object for their digest
// and confirms it is durable. An existing object must hold the same bytes.
func (q *quarantine) publish() error {
	defer q.discard()
	if err := q.share(); err != nil {
		return err
	}
	if err := q.keep(); err != nil {
		return err
	}
	if q.wrote {
		q.store.writes.Observe(nil)
	}
	return nil
}

// keep makes the quarantined bytes the directory's object for their digest.
func (q *quarantine) keep() error {
	// Publish only an inode whose final mode and contents are already synced.
	if err := q.file.Chmod(packageObjectMode); err != nil {
		return q.store.writeFailure(err)
	}
	if err := q.store.syncFile(q.file); err != nil {
		return q.store.writeFailure(err)
	}
	// Close can report a delayed write failure. Check it before linking
	// the object, leaving the private name for discard on either outcome.
	closeErr := q.file.Close()
	q.file = nil
	if closeErr != nil {
		return ErrAdmissionUnavailable
	}
	name := hex.EncodeToString(q.digest[:])
	if err := q.store.root.Link(q.name, name); err == nil {
		if q.store.bucket == nil {
			q.wrote = true
		}
	} else {
		if !errors.Is(err, os.ErrExist) {
			return q.store.writeFailure(err)
		}
		existing, err := q.store.openLocal(q.digest, q.size)
		if err != nil && q.store.bucket != nil {
			// Only this node's copy is damaged, and these bytes are the bucket's.
			if err := q.store.root.Remove(name); err != nil {
				return q.store.writeFailure(err)
			}
			if err := q.store.root.Link(q.name, name); err != nil {
				return q.store.writeFailure(err)
			}
			return q.store.syncRoot()
		}
		if err != nil {
			return err
		}
		syncErr := q.store.syncFile(existing)
		closeErr := existing.Close()
		if syncErr != nil || closeErr != nil {
			return q.store.writeFailure(errors.Join(syncErr, closeErr))
		}
	}
	// An existing link may have just been made by another upload, which has
	// not synced the directory yet. Neither upload may rely on the other.
	return q.store.syncRoot()
}

func (s *Store) syncRoot() error {
	directory, err := s.root.Open(".")
	if err != nil {
		return s.writeFailure(err)
	}
	syncErr := s.syncFile(directory)
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return s.writeFailure(errors.Join(syncErr, closeErr))
	}
	return nil
}

// open returns the stored object for digest, positioned at its start, from the
// directory or else through it from the bucket. A missing or damaged object
// fails closed.
func (s *Store) open(ctx context.Context, digest [sha256.Size]byte, size int64) (*os.File, error) {
	file, err := s.openLocal(digest, size)
	if s == nil || s.bucket == nil || !errors.Is(err, ErrObjectUnavailable) {
		return file, err
	}
	if err := s.bucket.Alone(ctx, digest, func() error { return s.fetch(digest, size) }); err != nil {
		return nil, ErrObjectUnavailable
	}
	return s.openLocal(digest, size)
}

// holds reports whether open can serve the package now.
func (s *Store) holds(ctx context.Context, digest []byte, size int64) (bool, error) {
	if len(digest) != sha256.Size {
		return false, nil
	}
	file, err := s.open(ctx, [sha256.Size]byte(digest), size)
	if errors.Is(err, ErrObjectUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, file.Close()
}

// fetch brings one package from the bucket into the directory. Requests that
// waited for another's fetch find it there.
func (s *Store) fetch(digest [sha256.Size]byte, size int64) error {
	if file, err := s.openLocal(digest, size); err == nil {
		return file.Close()
	}
	q, err := s.quarantine()
	if err != nil {
		return err
	}
	defer q.discard()
	if err := s.bucket.Get(digest, size, q.file); err != nil {
		return err
	}
	q.digest, q.size = digest, size
	return q.keep()
}

// openLocal returns the directory's object for digest only after reading it
// whole and matching both its size and SHA-256.
func (s *Store) openLocal(digest [sha256.Size]byte, size int64) (*os.File, error) {
	if s == nil || s.root == nil || size <= 0 {
		return nil, ErrAdmissionUnavailable
	}
	name := hex.EncodeToString(digest[:])
	listed, err := s.root.Lstat(name)
	if err != nil || !listed.Mode().IsRegular() {
		return nil, ErrObjectUnavailable
	}
	file, err := s.root.Open(name)
	if err != nil {
		return nil, ErrObjectUnavailable
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(listed, opened) || opened.Mode() != packageObjectMode || opened.Size() != size {
		_ = file.Close()
		return nil, ErrObjectUnavailable
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(file, size+1))
	if err != nil || count != size || subtle.ConstantTimeCompare(hash.Sum(nil), digest[:]) != 1 {
		_ = file.Close()
		return nil, ErrObjectUnavailable
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, ErrObjectUnavailable
	}
	return file, nil
}
