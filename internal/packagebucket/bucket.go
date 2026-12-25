package packagebucket

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
	"golang.org/x/sync/singleflight"
)

var (
	// ErrInvalid means the connection or an argument has an unusable shape.
	ErrInvalid = errors.New("package bucket request is invalid")
	// ErrUnavailable means the bucket did not answer, refused the request, or
	// has not been confirmed as this deployment's bucket yet.
	ErrUnavailable = errors.New("package bucket is unavailable")
	// ErrNotFound means the bucket has no object of that name.
	ErrNotFound = errors.New("package bucket has no such package")
	// ErrDamaged means the bucket's object is not the bytes its name promises.
	ErrDamaged = errors.New("package bucket holds a damaged package")
)

const (
	// controlTimeout bounds one small request.
	controlTimeout = 15 * time.Second
	// slowestTransfer is the rate, in bytes a second, below which a transfer
	// is given up. A transfer outlives the request that asked for it, because
	// other requests may be waiting for the same package.
	slowestTransfer = 4 << 20
	// partBytes is the size of one upload request. A larger package goes up in
	// parts: the largest one admitted is over what a single request may carry.
	partBytes = 64 << 20
)

// Bucket is one opened connection. It is safe for concurrent use.
type Bucket struct {
	client       *s3.Client
	name, prefix string
	partBytes    int64
}

var errDisallowedAddress = errors.New("package bucket address is not allowed")

// controlDialAddress checks the resolved address before connect, so hostnames
// resolving to disallowed ranges are refused alongside literal addresses.
func controlDialAddress(_, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil || disallowedAddress(target.Addr()) {
		return errDisallowedAddress
	}
	return nil
}

func newHTTPTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   controlDialAddress,
	}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Transport: obs.OutboundTransport(newHTTPTransport()),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Open prepares a connection. It contacts nothing, and takes no setting or
// credential from the environment, a shared configuration file or the host. It
// connects directly without an outbound proxy, follows no redirects, and
// refuses disallowed address ranges when dialling.
func Open(connection Connection) (*Bucket, error) {
	if !connection.Valid() {
		return nil, ErrInvalid
	}
	credentials := aws.Credentials{AccessKeyID: connection.AccessKeyID, SecretAccessKey: connection.SecretAccessKey, Source: "brewmdm-settings"}
	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(connection.Endpoint),
		Region:       connection.Region,
		HTTPClient:   newHTTPClient(),
		// Every S3-compatible server accepts the bucket in the path; many have
		// no host name for each bucket.
		UsePathStyle: true,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return credentials, nil
		}),
		// Many compatible servers refuse the client's newer default checksums.
		// Each request signs its body's SHA-256, and reads check the digest.
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	return &Bucket{client: client, name: connection.Bucket, prefix: connection.Prefix, partBytes: partBytes}, nil
}

// Probe proves, before a connection is saved, that it can do what the stores
// need: tell an absent object from a refusal, write, read back and tidy up.
func (bucket *Bucket) Probe(ctx context.Context) error {
	if bucket == nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, controlTimeout)
	defer cancel()
	id, err := uuid.NewRandom()
	if err != nil {
		return ErrUnavailable
	}
	key, content := path.Join(bucket.prefix, ".brewmdm-probe-"+id.String()), []byte(id.String())
	if _, err := bucket.read(ctx, key, int64(len(content))); !errors.Is(err, ErrNotFound) {
		if err == nil {
			err = ErrUnavailable
		}
		return err
	}
	if err := bucket.write(ctx, key, content); err != nil {
		return err
	}
	stored, readErr := bucket.read(ctx, key, int64(len(content)))
	_, deleteErr := bucket.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket.name, Key: &key})
	if readErr != nil {
		return readErr
	}
	if deleteErr != nil {
		return unavailable(deleteErr)
	}
	if !bytes.Equal(stored, content) {
		return ErrUnavailable
	}
	return nil
}

// read returns a small object whole. An object over limit bytes is damaged.
func (bucket *Bucket) read(ctx context.Context, key string, limit int64) ([]byte, error) {
	object, err := bucket.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket.name, Key: &key})
	if err != nil {
		return nil, unavailable(err)
	}
	content, readErr := io.ReadAll(io.LimitReader(object.Body, limit+1))
	closeErr := object.Body.Close()
	if readErr != nil || closeErr != nil {
		return nil, unavailable(errors.Join(readErr, closeErr))
	}
	if int64(len(content)) > limit {
		return nil, ErrDamaged
	}
	return content, nil
}

func (bucket *Bucket) write(ctx context.Context, key string, content []byte) error {
	if _, err := bucket.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &bucket.name, Key: &key, Body: bytes.NewReader(content), ContentLength: aws.Int64(int64(len(content))),
	}); err != nil {
		return unavailable(err)
	}
	return nil
}

// RefusedError is ErrUnavailable with the server's own error code.
type RefusedError struct{ Code string }

func (refused *RefusedError) Error() string        { return ErrUnavailable.Error() + ": " + refused.Code }
func (refused *RefusedError) Is(target error) bool { return target == ErrUnavailable }

var errorCode = regexp.MustCompile(`^[A-Za-z]{1,64}$`)

// unavailable reduces a client error to this package's errors and, at most, the
// server's error code. The client's own text can carry addresses and names.
func unavailable(err error) error {
	var absent *types.NoSuchKey
	if errors.As(err, &absent) {
		return ErrNotFound
	}
	var answer smithy.APIError
	if errors.As(err, &answer) && errorCode.MatchString(answer.ErrorCode()) {
		return &RefusedError{Code: answer.ErrorCode()}
	}
	return ErrUnavailable
}

// Store is one package store's part of the bucket.
type Store struct {
	bucket    *Bucket
	name      string
	confirmed atomic.Bool
	transfers singleflight.Group
}

// Store returns the named store. It moves no package until Confirm.
func (bucket *Bucket) Store(name string) *Store { return &Store{bucket: bucket, name: name} }

// Confirm lets packages move, once the caller knows that this is the bucket the
// deployment uses. Until then a node could mix two buckets.
func (store *Store) Confirm() { store.confirmed.Store(true) }

// Alone runs one transfer of a package at a time on this node, so that a fleet
// asking for a new package together fetches it once. Every caller that arrives
// before the transfer ends gets its result, a failure included. A caller whose
// ctx ends stops waiting, and the transfer goes on for the others: it must
// bound itself, and can outlive every request that asked for it.
func (store *Store) Alone(ctx context.Context, digest [sha256.Size]byte, transfer func() error) error {
	done := store.transfers.DoChan(string(digest[:]), func() (any, error) { return nil, transfer() })
	select {
	case result := <-done:
		return result.Err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (store *Store) key(name string) string {
	return path.Join(store.bucket.prefix, store.name, name)
}

func (store *Store) ready(size int64) bool {
	return store != nil && store.bucket != nil && store.confirmed.Load() && size > 0
}

func transferContext(size int64) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), time.Minute+time.Duration(size/slowestTransfer)*time.Second)
}

// Put makes size bytes of source the object for digest. An intact object that
// is already there is left alone, and a damaged one is replaced. Two nodes that
// put one package together write the same bytes, so either may finish last.
func (store *Store) Put(digest [sha256.Size]byte, source io.ReaderAt, size int64) error {
	_, err := store.PutWithResult(digest, source, size)
	return err
}

// PutWithResult reports whether Put wrote the object. Finding an intact
// copy proves that the bucket can be read, even when it refuses writes.
func (store *Store) PutWithResult(digest [sha256.Size]byte, source io.ReaderAt, size int64) (bool, error) {
	if !store.ready(size) || source == nil {
		return false, ErrUnavailable
	}
	if err := store.Get(digest, size, io.Discard); err == nil || !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrDamaged) {
		return false, err
	}
	ctx, cancel := transferContext(size)
	defer cancel()
	key := store.key(hex.EncodeToString(digest[:]))
	if size > store.bucket.partBytes {
		err := store.bucket.upload(ctx, key, source, size)
		return err == nil, err
	}
	if _, err := store.bucket.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &store.bucket.name, Key: &key, Body: io.NewSectionReader(source, 0, size), ContentLength: &size,
	}); err != nil {
		return false, unavailable(err)
	}
	return true, nil
}

// upload sends a large object in parts. The object appears only when the last
// request completes it.
func (bucket *Bucket) upload(ctx context.Context, key string, source io.ReaderAt, size int64) error {
	created, err := bucket.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: &bucket.name, Key: &key})
	if err != nil {
		return unavailable(err)
	}
	var parts []types.CompletedPart
	for offset, number := int64(0), int32(1); offset < size; offset, number = offset+bucket.partBytes, number+1 {
		length := min(bucket.partBytes, size-offset)
		part, err := bucket.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: &bucket.name, Key: &key, UploadId: created.UploadId, PartNumber: aws.Int32(number),
			Body: io.NewSectionReader(source, offset, length), ContentLength: &length,
		})
		if err != nil {
			bucket.abandon(key, created.UploadId)
			return unavailable(err)
		}
		parts = append(parts, types.CompletedPart{ETag: part.ETag, PartNumber: aws.Int32(number)})
	}
	if _, err := bucket.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: &bucket.name, Key: &key, UploadId: created.UploadId, MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	}); err != nil {
		bucket.abandon(key, created.UploadId)
		return unavailable(err)
	}
	return nil
}

// abandon frees the parts of a failed upload. A bucket lifecycle rule clears
// the ones this request cannot.
func (bucket *Bucket) abandon(key string, upload *string) {
	ctx, cancel := context.WithTimeout(context.Background(), controlTimeout)
	defer cancel()
	_, _ = bucket.client.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: &bucket.name, Key: &key, UploadId: upload})
}

// Get copies the object for digest to destination. The bytes are trustworthy
// only once it returns nil: it checks the size and the digest as they pass.
func (store *Store) Get(digest [sha256.Size]byte, size int64, destination io.Writer) error {
	if !store.ready(size) || destination == nil {
		return ErrUnavailable
	}
	ctx, cancel := transferContext(size)
	defer cancel()
	key := store.key(hex.EncodeToString(digest[:]))
	object, err := store.bucket.client.GetObject(ctx, &s3.GetObjectInput{Bucket: &store.bucket.name, Key: &key})
	if err != nil {
		return unavailable(err)
	}
	defer func() { _ = object.Body.Close() }()
	hash := sha256.New()
	count, err := io.Copy(io.MultiWriter(destination, hash), io.LimitReader(object.Body, size+1))
	if err != nil {
		return ErrUnavailable
	}
	if count != size || subtle.ConstantTimeCompare(hash.Sum(nil), digest[:]) != 1 {
		return ErrDamaged
	}
	return nil
}

// Marker is the identity this store's part of the bucket carries.
func (store *Store) Marker() Marker { return Marker{store: store} }

// Marker reads and writes that identity, as storemarker.Marker does for a
// directory. It works before Confirm, because Confirm depends on it.
type Marker struct{ store *Store }

// markerBytes is a canonical UUID and a line end.
const markerBytes = 37

// Read returns the identity. An absent or malformed marker identifies nothing.
func (marker Marker) Read() (uuid.UUID, bool, error) {
	if marker.store == nil || marker.store.bucket == nil {
		return uuid.Nil, false, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), controlTimeout)
	defer cancel()
	content, err := marker.store.bucket.read(ctx, marker.store.key(storemarker.Name), markerBytes)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDamaged) {
		return uuid.Nil, false, nil
	}
	if err != nil {
		return uuid.Nil, false, err
	}
	id, found := storemarker.Parse(content)
	return id, found, nil
}

// Write replaces the identity and confirms that it reads back.
func (marker Marker) Write(id uuid.UUID) error {
	if marker.store == nil || marker.store.bucket == nil || id == uuid.Nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), controlTimeout)
	defer cancel()
	if err := marker.store.bucket.write(ctx, marker.store.key(storemarker.Name), storemarker.Format(id)); err != nil {
		return err
	}
	if stored, found, err := marker.Read(); err != nil {
		return err
	} else if !found || stored != id {
		return ErrUnavailable
	}
	return nil
}
