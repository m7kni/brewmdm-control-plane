package update

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

// PackageStore owns immutable package bytes beneath one pre-existing,
// non-writable-by-others directory. os.Root keeps all later path resolution
// pinned to that opened directory, even if its pathname is renamed.
//
// With a bucket, the bucket holds the packages and the directory is this node's
// own checked copy of the ones it has handled.
type PackageStore struct {
	root   *os.Root
	bucket *packagebucket.Store
	writes *packagebucket.WriteHealth
}

type packageMaterial struct {
	digest [sha256.Size]byte
	size   uint64
}

func NewPackageStore(rootPath string) (*PackageStore, error) {
	if !filepath.IsAbs(rootPath) || filepath.Clean(rootPath) != rootPath {
		return nil, ErrUnavailable
	}
	initial, err := os.Lstat(rootPath)
	if err != nil || !initial.IsDir() || initial.Mode()&os.ModeSymlink != 0 || initial.Mode().Perm()&0o022 != 0 {
		return nil, ErrUnavailable
	}
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, ErrUnavailable
	}
	directory, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, ErrUnavailable
	}
	opened, statErr := directory.Stat()
	closeErr := directory.Close()
	if statErr != nil || closeErr != nil || !opened.IsDir() || opened.Mode().Perm()&0o022 != 0 || !os.SameFile(initial, opened) {
		_ = root.Close()
		return nil, ErrUnavailable
	}
	return &PackageStore{root: root}, nil
}

// Marker is the identity this store's directory carries.
func (store *PackageStore) Marker() storemarker.Marker {
	if store == nil {
		return storemarker.Marker{}
	}
	return storemarker.New(store.root)
}

// UseBucket keeps the packages in bucket. Call it before the store serves.
func (store *PackageStore) UseBucket(bucket *packagebucket.Store) { store.bucket = bucket }

// WatchWrites reports failures to this node's administrator view.
func (store *PackageStore) WatchWrites(writes *packagebucket.WriteHealth) { store.writes = writes }

// Identity is the identity of the storage every node must share: the bucket,
// or the directory where there is none.
func (store *PackageStore) Identity() storemarker.Identity {
	if store != nil && store.bucket != nil {
		return store.bucket.Marker()
	}
	return store.Marker()
}

// Close releases the directory. A fetch from the bucket can still be running
// for a request that has gone. It then finds the directory closed and fails.
func (store *PackageStore) Close() error {
	if store == nil || store.root == nil {
		return ErrUnavailable
	}
	if err := store.root.Close(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func packageMaterialFromManifest(value endpointupdate.ManifestV1) (packageMaterial, error) {
	decoded, err := decodePackageDigest(value.PackageSHA256)
	if err != nil || value.PackageSizeBytes < endpointupdate.EndpointUpdateV1MinimumPackageSizeBytes || value.PackageSizeBytes > endpointupdate.EndpointUpdateV1MaximumPackageSizeBytes {
		return packageMaterial{}, ErrInvalidInput
	}
	return packageMaterial{digest: decoded, size: value.PackageSizeBytes}, nil
}

func decodePackageDigest(value string) ([sha256.Size]byte, error) {
	var result [sha256.Size]byte
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return result, ErrInvalidInput
	}
	copy(result[:], decoded)
	return result, nil
}

func (store *PackageStore) Store(expected packageMaterial, source io.Reader) error {
	if source == nil {
		return ErrUnavailable
	}
	var uploaded bool
	err := store.receive(expected, func(file *os.File) error {
		if err := copyPackage(file, source, expected); err != nil {
			return err
		}
		if store.bucket == nil {
			return nil
		}
		var err error
		uploaded, err = store.bucket.PutWithResult(expected.digest, file, int64(expected.size)) // #nosec G115 -- receive bounds expected.size by the manifest maximum.
		if err != nil {
			return packagebucket.WriteFailure(ErrUnavailable, err)
		}
		return nil
	})
	if store != nil && (err != nil || uploaded) {
		store.writes.Observe(err)
	}
	return err
}

// receive fills a private file and makes it the directory's object.
func (store *PackageStore) receive(expected packageMaterial, fill func(*os.File) error) error {
	if store == nil || store.root == nil || expected.size < endpointupdate.EndpointUpdateV1MinimumPackageSizeBytes || expected.size > endpointupdate.EndpointUpdateV1MaximumPackageSizeBytes {
		return ErrUnavailable
	}
	temporary, err := uuid.NewRandom()
	if err != nil {
		return ErrUnavailable
	}
	temporaryName := ".package-" + temporary.String()
	file, err := store.root.OpenFile(temporaryName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return packagebucket.WriteFailure(ErrUnavailable, err)
	}
	removeTemporary := true
	defer func() {
		_ = file.Close()
		if removeTemporary {
			_ = store.root.Remove(temporaryName)
		}
	}()

	if err := fill(file); err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return packagebucket.WriteFailure(ErrUnavailable, err)
	}
	name := hex.EncodeToString(expected.digest[:])
	if err := store.publish(temporaryName, name, expected); err != nil {
		return err
	}
	removeTemporary = false
	return nil
}

// Open returns the package from the directory, or else through it from the
// bucket. A missing or damaged package fails closed.
func (store *PackageStore) Open(ctx context.Context, expected packageMaterial) (io.ReadCloser, error) {
	file, err := store.openLocal(expected)
	if err == nil || store == nil || store.bucket == nil {
		return file, err
	}
	if err := store.bucket.Alone(ctx, expected.digest, func() error { return store.fetch(expected) }); err != nil {
		return nil, ErrUnavailable
	}
	return store.openLocal(expected)
}

// fetch brings one package from the bucket into the directory. Requests that
// waited for another's fetch find it there.
func (store *PackageStore) fetch(expected packageMaterial) error {
	if file, err := store.openLocal(expected); err == nil {
		return file.Close()
	}
	return store.receive(expected, func(file *os.File) error {
		return store.bucket.Get(expected.digest, int64(expected.size), file) // #nosec G115 -- receive bounds expected.size by the manifest maximum.
	})
}

func (store *PackageStore) openLocal(expected packageMaterial) (io.ReadCloser, error) {
	if store == nil || store.root == nil || expected.size < endpointupdate.EndpointUpdateV1MinimumPackageSizeBytes || expected.size > endpointupdate.EndpointUpdateV1MaximumPackageSizeBytes {
		return nil, ErrUnavailable
	}
	name := hex.EncodeToString(expected.digest[:])
	info, err := store.root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return nil, ErrUnavailable
	}
	file, err := store.root.Open(name)
	if err != nil {
		return nil, ErrUnavailable
	}
	opened, statErr := file.Stat()
	if !openedPackageMatches(info, opened, statErr, expected.size) {
		_ = file.Close()
		return nil, ErrUnavailable
	}
	hash := sha256.New()
	count, copyErr := io.Copy(hash, io.LimitReader(file, int64(expected.size)+1))
	if copyErr != nil || count != int64(expected.size) || !equalDigest(hash.Sum(nil), expected.digest[:]) {
		_ = file.Close()
		return nil, ErrUnavailable
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, ErrUnavailable
	}
	return file, nil
}

func openedPackageMatches(listed, opened os.FileInfo, statErr error, size uint64) bool {
	if statErr != nil || opened == nil || listed == nil || !opened.Mode().IsRegular() || !os.SameFile(listed, opened) {
		return false
	}
	openedSize := opened.Size()
	return openedSize >= 0 && uint64(openedSize) == size // #nosec G115 -- negativity is rejected before conversion.
}

func copyPackage(destination io.Writer, source io.Reader, expected packageMaterial) error {
	tracked := &packagebucket.Destination{Writer: destination}
	hash := sha256.New()
	count, copyErr := io.Copy(io.MultiWriter(tracked, hash), io.LimitReader(source, int64(expected.size)+1)) // #nosec G115 -- Store bounds expected.size by the manifest maximum before calling here.
	if tracked.Err != nil {
		return packagebucket.WriteFailure(ErrUnavailable, tracked.Err)
	}
	if copyErr != nil || count != int64(expected.size) || !equalDigest(hash.Sum(nil), expected.digest[:]) { // #nosec G115 -- Store bounds expected.size by the manifest maximum before calling here.
		return ErrInvalidInput
	}
	return nil
}

func (store *PackageStore) publish(temporaryName, name string, expected packageMaterial) error {
	linkErr := store.root.Link(temporaryName, name)
	if linkErr != nil {
		if !errors.Is(linkErr, os.ErrExist) {
			return packagebucket.WriteFailure(ErrUnavailable, linkErr)
		}
		// Another upload, perhaps on another node, published these bytes first.
		existing, err := store.openLocal(expected)
		switch {
		case err == nil:
			if err := existing.Close(); err != nil {
				return packagebucket.WriteFailure(ErrUnavailable, err)
			}
		case store.bucket == nil:
			return err
		default:
			// Only this node's copy is damaged, and these bytes are the bucket's.
			if err := store.root.Remove(name); err != nil {
				return packagebucket.WriteFailure(ErrUnavailable, err)
			}
			if err := store.root.Link(temporaryName, name); err != nil {
				return packagebucket.WriteFailure(ErrUnavailable, err)
			}
		}
	}
	// The other upload may not have synced its link yet, so this one does not
	// rely on it.
	if err := store.syncRoot(); err != nil {
		return err
	}
	if err := store.root.Remove(temporaryName); err != nil {
		return packagebucket.WriteFailure(ErrUnavailable, err)
	}
	if err := store.syncRoot(); err != nil {
		return err
	}
	// With a bucket the directory is only a cache. A local link cannot
	// demonstrate that the bucket has started accepting writes again.
	if store.bucket == nil && linkErr == nil {
		store.writes.Observe(nil)
	}
	return nil
}

func (store *PackageStore) syncRoot() error {
	directory, err := store.root.Open(".")
	if err != nil {
		return packagebucket.WriteFailure(ErrUnavailable, err)
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		err = errors.Join(syncErr, closeErr)
		return packagebucket.WriteFailure(ErrUnavailable, err)
	}
	return nil
}

func equalDigest(left, right []byte) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare(left, right) == 1
}
