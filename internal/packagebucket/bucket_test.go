package packagebucket_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket/buckettest"
	"github.com/m7kni/brewmdm-control-plane/internal/storemarker"
)

func open(t *testing.T, connection packagebucket.Connection) *packagebucket.Bucket {
	t.Helper()
	bucket, err := packagebucket.Open(connection)
	if err != nil {
		t.Fatal(err)
	}
	return bucket
}

func get(store *packagebucket.Store, content []byte) ([]byte, error) {
	var got bytes.Buffer
	err := store.Get(sha256.Sum256(content), int64(len(content)), &got)
	return got.Bytes(), err
}

func TestBucketKeepsOneIntactObjectForEachPackage(t *testing.T) {
	content := bytes.Repeat([]byte("synthetic package\n"), 100)
	digest := sha256.Sum256(content)
	for name, part := range map[string]int64{"one request": 1 << 20, "in parts": 700} {
		t.Run(name, func(t *testing.T) {
			server := buckettest.Start(t)
			bucket := open(t, server.Connection("packages"))
			bucket.SetPartBytes(part)
			store := bucket.Store("package-catalogue")
			put := func() error { return store.Put(digest, bytes.NewReader(content), int64(len(content))) }

			if err := put(); !errors.Is(err, packagebucket.ErrUnavailable) || len(server.Names()) != 0 {
				t.Fatalf("put before the bucket is confirmed = %v, objects %v", err, server.Names())
			}
			store.Confirm()
			if _, err := get(store, content); !errors.Is(err, packagebucket.ErrNotFound) {
				t.Fatalf("get an absent package = %v", err)
			}
			if err := put(); err != nil {
				t.Fatal(err)
			}
			if got, err := get(store, content); err != nil || !bytes.Equal(got, content) {
				t.Fatalf("get = %d bytes, %v", len(got), err)
			}
			if want := []string{"packages/brewmdm/packages/package-catalogue/" + hex.EncodeToString(digest[:])}; !slices.Equal(server.Names(), want) {
				t.Fatalf("objects = %v, want %v", server.Names(), want)
			}
			putWithResult := func() (bool, error) {
				return store.PutWithResult(digest, bytes.NewReader(content), int64(len(content)))
			}
			if wrote, err := putWithResult(); err != nil || wrote || server.Stored() != 1 {
				t.Fatalf("second publisher = %v, wrote=%t after %d writes, want the first object kept", err, wrote, server.Stored())
			}

			// The same size, so only the digest can tell.
			server.Replace(hex.EncodeToString(digest[:]), bytes.Repeat([]byte("x"), len(content)))
			if _, err := get(store, content); !errors.Is(err, packagebucket.ErrDamaged) {
				t.Fatalf("get a damaged package = %v", err)
			}
			if wrote, err := putWithResult(); err != nil || !wrote {
				t.Fatalf("replace a damaged package: %v, wrote=%t", err, wrote)
			}
			if got, err := get(store, content); err != nil || !bytes.Equal(got, content) {
				t.Fatalf("get after the repair = %d bytes, %v", len(got), err)
			}
		})
	}
}

func TestBucketIdentity(t *testing.T) {
	server := buckettest.Start(t)
	first, other := open(t, server.Connection("packages")).Store("package-catalogue"), open(t, server.Connection("elsewhere")).Store("package-catalogue")
	if _, found, err := first.Marker().Read(); err != nil || found {
		t.Fatalf("unmarked bucket = %v, %v", found, err)
	}
	id := uuid.New()
	if err := first.Marker().Write(id); err != nil {
		t.Fatal(err)
	}
	if got, found, err := open(t, server.Connection("packages")).Store("package-catalogue").Marker().Read(); err != nil || !found || got != id {
		t.Fatalf("identity through another connection = %s, %v, %v", got, found, err)
	}
	if _, found, err := other.Marker().Read(); err != nil || found {
		t.Fatalf("another bucket carries the identity: %v, %v", found, err)
	}
	server.Replace(storemarker.Name, []byte("not an identity"))
	if _, found, err := first.Marker().Read(); err != nil || found {
		t.Fatalf("malformed marker = %v, %v", found, err)
	}
	server.Refuse(true)
	if _, _, err := first.Marker().Read(); !errors.Is(err, packagebucket.ErrUnavailable) {
		t.Fatalf("marker behind a refusal = %v, want unavailable and never absent", err)
	}
}

func TestProbeLeavesNothingAndNamesOnlyTheErrorCode(t *testing.T) {
	server := buckettest.Start(t)
	connection := server.Connection("packages")
	if err := open(t, connection).Probe(t.Context()); err != nil || len(server.Names()) != 0 {
		t.Fatalf("probe = %v, objects left %v", err, server.Names())
	}
	server.Refuse(true)
	err := open(t, connection).Probe(t.Context())
	if !errors.Is(err, packagebucket.ErrUnavailable) || err.Error() != "package bucket is unavailable: AccessDenied" {
		t.Fatalf("refused probe = %v", err)
	}
	for _, printed := range []string{fmt.Sprint(connection), fmt.Sprintf("%+v", connection), fmt.Sprintf("%#v", connection), connection.LogValue().String()} {
		if strings.Contains(printed, connection.SecretAccessKey) {
			t.Fatal("a printed connection carries its secret key")
		}
	}
}

func TestConnectionShape(t *testing.T) {
	valid := packagebucket.Connection{Endpoint: "https://storage.example.test", Region: "auto", Bucket: "brewmdm-packages", AccessKeyID: "key", SecretAccessKey: "synthetic"}
	if !valid.Valid() {
		t.Fatal("the ordinary connection is refused")
	}
	for name, endpoint := range map[string]string{
		"private IPv4 HTTPS":     "https://10.1.2.3:9000",
		"private 172.16 HTTPS":   "https://172.16.0.1:9000",
		"private 192.168 HTTPS":  "https://192.168.250.10:9000",
		"private IPv6 ULA HTTPS": "https://[fd12::1]:9000",
		"loopback HTTPS":         "https://127.0.0.1:9000",
		"loopback IPv4 HTTP":     "http://127.0.0.1:9000",
		"loopback IPv6 HTTP":     "http://[::1]:9000",
	} {
		allowed := valid
		allowed.Endpoint = endpoint
		if !allowed.Valid() {
			t.Errorf("%s (%s) is refused", name, endpoint)
		}
	}
	for name, change := range map[string]func(*packagebucket.Connection){
		"plain HTTP to another host": func(c *packagebucket.Connection) { c.Endpoint = "http://storage.example.test" },
		"plain HTTP by name":         func(c *packagebucket.Connection) { c.Endpoint = "http://localhost:9000" },
		"path in the endpoint":       func(c *packagebucket.Connection) { c.Endpoint = "https://storage.example.test/bucket" },
		"user in the address":        func(c *packagebucket.Connection) { c.Endpoint = "https://user@storage.example.test" },
		"link-local IPv4":            func(c *packagebucket.Connection) { c.Endpoint = "https://169.254.169.254" },
		"link-local IPv4 with port":  func(c *packagebucket.Connection) { c.Endpoint = "https://169.254.1.2:9000" },
		"link-local IPv6":            func(c *packagebucket.Connection) { c.Endpoint = "https://[fe80::1]" },
		"zoned link-local IPv6":      func(c *packagebucket.Connection) { c.Endpoint = "https://[fe80::1%25eth0]" },
		"mapped link-local IPv6":     func(c *packagebucket.Connection) { c.Endpoint = "https://[::ffff:169.254.169.254]" },
		"unspecified IPv4":           func(c *packagebucket.Connection) { c.Endpoint = "https://0.0.0.0" },
		"this-network IPv4":          func(c *packagebucket.Connection) { c.Endpoint = "https://0.1.2.3" },
		"unspecified IPv6":           func(c *packagebucket.Connection) { c.Endpoint = "https://[::]" },
		"mapped unspecified IPv6":    func(c *packagebucket.Connection) { c.Endpoint = "https://[::ffff:0.0.0.0]" },
		"multicast IPv4":             func(c *packagebucket.Connection) { c.Endpoint = "https://224.0.0.1" },
		"multicast IPv6":             func(c *packagebucket.Connection) { c.Endpoint = "https://[ff02::1]" },
		"no endpoint":                func(c *packagebucket.Connection) { c.Endpoint = "" },
		"no region":                  func(c *packagebucket.Connection) { c.Region = "" },
		"bucket with a path":         func(c *packagebucket.Connection) { c.Bucket = "packages/other" },
		"prefix that climbs":         func(c *packagebucket.Connection) { c.Prefix = "../other" },
		"prefix with a slash":        func(c *packagebucket.Connection) { c.Prefix = "packages/" },
		"no access key":              func(c *packagebucket.Connection) { c.AccessKeyID = "" },
		"line end in the secret":     func(c *packagebucket.Connection) { c.SecretAccessKey = "synthetic\n" },
	} {
		changed := valid
		change(&changed)
		if changed.Valid() {
			t.Errorf("%s is accepted", name)
		}
	}
}

func TestClientRefusesRedirects(t *testing.T) {
	for _, status := range []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var targetHits atomic.Int32
			target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				writer.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(target.Close)

			redirector := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				http.Redirect(writer, request, target.URL+"/object", status)
			}))
			t.Cleanup(redirector.Close)

			bucket := open(t, packagebucket.Connection{
				Endpoint:        redirector.URL,
				Region:          "test-1",
				Bucket:          "packages",
				Prefix:          "brewmdm/packages",
				AccessKeyID:     "synthetic-access-key",
				SecretAccessKey: "synthetic-secret-key",
			})
			err := bucket.Probe(t.Context())
			if !errors.Is(err, packagebucket.ErrUnavailable) {
				t.Fatalf("probe against HTTP %d redirect = %v, want %v", status, err, packagebucket.ErrUnavailable)
			}
			if hits := targetHits.Load(); hits != 0 {
				t.Fatalf("storage client followed HTTP %d redirect (%d requests reached target)", status, hits)
			}
		})
	}
}

func TestCopyDirectoryChecksEveryDigest(t *testing.T) {
	server, directory := buckettest.Start(t), t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	named := func(content string) string {
		digest := sha256.Sum256([]byte(content))
		return hex.EncodeToString(digest[:])
	}
	write(named("first"), "first")
	write(named("second"), "second")
	damaged := named("third")
	write(damaged, "not the third")
	write(storemarker.Name, uuid.NewString()+"\n")
	write(".quarantine-unfinished", "part of a package")

	store := open(t, server.Connection("packages")).Store("package-catalogue")
	store.Confirm()
	result, err := store.CopyDirectory(directory)
	if err != nil || result.Copied != 2 || result.Present != 0 || !slices.Equal(result.Damaged, []string{damaged}) {
		t.Fatalf("copy = %+v, %v", result, err)
	}
	if len(server.Names()) != 2 {
		t.Fatalf("objects = %v, want the two intact packages only", server.Names())
	}
	// A run after an interruption checks what is there and repairs what is not right.
	server.Replace(named("second"), []byte("2econd"))
	result, err = store.CopyDirectory(directory)
	if err != nil || result.Copied != 1 || result.Present != 1 {
		t.Fatalf("second copy = %+v, %v", result, err)
	}
	if got, err := get(store, []byte("second")); err != nil || string(got) != "second" {
		t.Fatalf("repaired object = %q, %v", got, err)
	}
}

// watchedContext reports when its holder starts to wait for it.
type watchedContext struct {
	context.Context
	waits chan<- struct{}
}

func (ctx watchedContext) Done() <-chan struct{} {
	select {
	case ctx.waits <- struct{}{}:
	default:
	}
	return ctx.Context.Done()
}

// With the bucket down, a fleet that asks for one package waits for one
// failure and not for one after another.
func TestTransfersShareOneFailure(t *testing.T) {
	const callers = 20
	store := open(t, buckettest.Start(t).Connection("packages")).Store("packages")
	failure := errors.New("synthetic bucket outage")
	waits, release := make(chan struct{}, callers), make(chan struct{})
	var transfers atomic.Int32
	results := make(chan error, callers)
	for range callers {
		go func() {
			results <- store.Alone(watchedContext{t.Context(), waits}, sha256.Sum256(nil), func() error {
				transfers.Add(1)
				<-release
				return failure
			})
		}()
	}
	joined := time.After(5 * time.Second)
	for waiting := 0; waiting < callers; {
		select {
		case <-waits:
			waiting++
		case <-joined:
			waiting = callers // They wait where no request can stop them.
		}
	}
	close(release)
	for range callers {
		if err := <-results; !errors.Is(err, failure) {
			t.Fatalf("a waiting caller got %v, want the transfer's failure", err)
		}
	}
	if ran := transfers.Load(); ran != 1 {
		t.Fatalf("%d callers waited for %d failed transfers in turn, want one shared failure", callers, ran)
	}
	// A failure is not kept: the next request tries again.
	if err := store.Alone(t.Context(), sha256.Sum256(nil), func() error { return nil }); err != nil {
		t.Fatalf("the request after a failure = %v", err)
	}
}

// Whichever caller leaves, the transfer goes on for the ones that stay.
func TestCancelledCallerLeavesTheTransferRunning(t *testing.T) {
	for _, leaver := range []string{"the caller that started it", "a caller that joined it"} {
		t.Run(leaver, func(t *testing.T) {
			store := open(t, buckettest.Start(t).Connection("packages")).Store("packages")
			started, release := make(chan struct{}, 2), make(chan struct{})
			finish := sync.OnceFunc(func() { close(release) })
			t.Cleanup(finish)
			call := func(ctx context.Context) <-chan error {
				result := make(chan error, 1)
				go func() {
					result <- store.Alone(ctx, sha256.Sum256(nil), func() error {
						started <- struct{}{}
						<-release
						return nil
					})
				}()
				return result
			}
			leaving, leave := context.WithCancel(t.Context())
			defer leave()
			waits := make(chan struct{}, 1)
			firstContext, secondContext := context.Context(leaving), context.Context(watchedContext{t.Context(), waits})
			if leaver == "a caller that joined it" {
				firstContext, secondContext = t.Context(), watchedContext{leaving, waits}
			}
			first := call(firstContext)
			<-started
			second := call(secondContext)
			select {
			case <-waits:
			case <-time.After(5 * time.Second): // It waits where no request can stop it.
			}
			gone, stays := first, second
			if leaver == "a caller that joined it" {
				gone, stays = second, first
			}
			leave()
			select {
			case err := <-gone:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("the cancelled caller got %v, want its cancellation", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("a cancelled caller was still waiting for the transfer")
			}
			finish()
			if err := <-stays; err != nil {
				t.Fatalf("the caller that stayed got %v, want the package", err)
			}
			if len(started) != 0 {
				t.Fatal("the caller that stayed started a second transfer")
			}
		})
	}
}
