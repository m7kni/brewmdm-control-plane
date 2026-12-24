package userenrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket/buckettest"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

const (
	bucketPackage = "synthetic package bytes"
	poolSize      = 2
)

// coldNode is a portal whose only copy of the offered package is in a bucket,
// on a pool of poolSize connections.
type coldNode struct {
	*fixture
	bucket *buckettest.Server
	pool   *pgxpool.Pool
}

func newColdNode(t *testing.T) coldNode {
	t.Helper()
	f, server := newFixture(t), buckettest.Start(t)
	bucket, err := packagebucket.Open(server.Connection("packages"))
	if err != nil {
		t.Fatal(err)
	}
	objects := bucket.Store("endpoint-update-packages")
	objects.Confirm()
	digest := sha256.Sum256([]byte(bucketPackage))
	if err := objects.Put(digest, bytes.NewReader([]byte(bucketPackage)), int64(len(bucketPackage))); err != nil {
		t.Fatal(err)
	}
	owner, release, manifest := f.person("owner").UserID, uuid.New(), uuid.New()
	f.exec("INSERT INTO endpoint_update_releases(id,release_version,endpoint_update_variant,created_by_user_id,created_at) VALUES ($1,'1.2.3','test',$2,clock_timestamp())", release, owner)
	f.exec("INSERT INTO endpoint_update_release_manifests(release_id,ring,endpoint_update_variant,manifest_id,manifest_digest,signed_manifest,verified_at) VALUES ($1,'broad','test',$2,sha256('manifest'),'manifest',clock_timestamp())", release, manifest)
	f.exec("INSERT INTO endpoint_update_rollout_rings(release_id,ring,state,updated_at) VALUES ($1,'broad','active',clock_timestamp())", release)
	f.exec("INSERT INTO endpoint_update_packages(release_id,manifest_id,endpoint_update_variant,package_sha256,signed_size) VALUES ($1,$2,'test',$3,$4)", release, manifest, digest[:], len(bucketPackage))

	config := f.config.Pool.Config()
	config.MaxConns = poolSize
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	directory, err := update.NewPackageStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directory.Close() })
	directory.UseBucket(objects)
	f.config.Pool, f.config.Packages = pool, update.NewPackageService(pool, directory)
	if f.service, err = New(f.config); err != nil {
		t.Fatal(err)
	}
	return coldNode{fixture: f, bucket: server, pool: pool}
}

// countingAuthority counts the people it has let through.
type countingAuthority struct {
	*fixtureAuthority
	admitted atomic.Int64
}

func (source *countingAuthority) LockEnrolmentIdentityTx(ctx context.Context, tx pgx.Tx, identity oidc.EnrolmentIdentity) (bool, error) {
	active, err := source.fixtureAuthority.LockEnrolmentIdentityTx(ctx, tx, identity)
	if active {
		source.admitted.Add(1)
	}
	return active, err
}

// download answers the bytes one page session is given.
func (node coldNode) download(ctx context.Context, token string) (string, error) {
	pkg, err := node.service.OpenAgentPackage(ctx, token)
	if err != nil {
		return "", err
	}
	content, err := io.ReadAll(pkg.Body)
	return string(content), errors.Join(err, pkg.Body.Close())
}

// A bucket that stalls holds up the people waiting for the package, and
// nothing else that needs the database.
func TestStalledPackageDownloadsLeaveThePoolFree(t *testing.T) {
	t.Parallel()
	node := newColdNode(t)
	var tokens []string
	for _, subject := range []string{"first", "second", "third", "fourth"} {
		tokens = append(tokens, node.signIn(node.person(subject)))
	}
	authority := &countingAuthority{fixtureAuthority: node.authority}
	node.config.Authority = authority
	var err error
	if node.service, err = New(node.config); err != nil {
		t.Fatal(err)
	}
	asked, release := node.bucket.Hold(t)
	type answer struct {
		content string
		err     error
	}
	answers := make(chan answer, len(tokens))
	for _, token := range tokens {
		go func() {
			content, err := node.download(t.Context(), token)
			answers <- answer{content, err}
		}()
	}
	<-asked
	// A free connection proves nothing until every download has been admitted,
	// or the pool has kept the rest out for long enough to show it is full.
	for deadline := time.Now().Add(5 * time.Second); authority.admitted.Load() < int64(len(tokens)) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var one int
	if err := node.pool.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		t.Errorf("a query beside %d stalled downloads got no connection from a pool of %d: %v", len(tokens), poolSize, err)
	}
	if n := len(answers); n != 0 {
		t.Errorf("%d downloads ended while the bucket was stalled", n)
	}
	release()
	for range tokens {
		if got := <-answers; got.err != nil || got.content != bucketPackage {
			t.Errorf("download after the stall = %q, %v", got.content, got.err)
		}
	}
}

// The package can take minutes to arrive. Whoever has lost the right to it by
// then gets nothing, and the refusal is audited as it is before a fetch.
func TestEnrolmentLostDuringThePackageFetchIsRefused(t *testing.T) {
	t.Parallel()
	for name, lost := range map[string]struct {
		change string
		person bool
		want   error
		reason audit.UserEnrolmentRefusal
	}{
		"signed out":      {"UPDATE user_enrolment_sign_ins SET ended_at=clock_timestamp() WHERE user_id=$1", true, ErrSignedOut, ""},
		"expired":         {"UPDATE user_enrolment_sign_ins SET expires_at=clock_timestamp() WHERE user_id=$1", true, ErrSignedOut, ""},
		"person disabled": {"UPDATE users SET state='disabled' WHERE id=$1", true, ErrRefused, audit.UserEnrolmentUserInactive},
		"release halted":  {"UPDATE endpoint_update_releases SET halted_at=clock_timestamp()", false, ErrNotOffered, audit.UserEnrolmentUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			node := newColdNode(t)
			person := node.person("person")
			token := node.signIn(person)
			asked, release := node.bucket.Hold(t)
			var content string
			var err error
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				content, err = node.download(t.Context(), token)
			}()
			<-asked
			var args []any
			if lost.person {
				args = append(args, person.UserID)
			}
			changing, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, changeErr := node.harness.AdminPool().Exec(changing, lost.change, args...); changeErr != nil {
				t.Errorf("the change waited for the package fetch: %v", changeErr)
			}
			release()
			<-ended
			if !errors.Is(err, lost.want) || content != "" {
				t.Errorf("download = %q, %v, want %v", content, err, lost.want)
			}
			if lost.reason != "" && node.refusals(person, audit.UserEnrolmentStageAgent, lost.reason) != 1 {
				t.Errorf("the refusal was not audited once as %s", lost.reason)
			}
		})
	}
}

// A package the bucket cannot supply is one audited refusal, not two.
func TestAFailedPackageFetchIsAuditedOnce(t *testing.T) {
	t.Parallel()
	node := newColdNode(t)
	person := node.person("person")
	token := node.signIn(person)
	node.bucket.Refuse(true)
	if content, err := node.download(t.Context(), token); !errors.Is(err, ErrUnavailable) || content != "" {
		t.Errorf("download without the bucket = %q, %v", content, err)
	}
	if n := node.refusals(person, audit.UserEnrolmentStageAgent, audit.UserEnrolmentUnavailable); n != 1 {
		t.Errorf("refusal audits = %d, want 1", n)
	}
}
