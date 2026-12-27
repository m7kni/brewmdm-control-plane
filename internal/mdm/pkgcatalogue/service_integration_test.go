package pkgcatalogue_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg/flatpkgtest"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

var (
	authorityOnce sync.Once
	authorities   map[string]*flatpkgtest.Authority
	authorityErr  error
)

// signers returns synthetic authorities: the trusted default team, a second
// trusted team, and an authority whose root the policy does not trust.
func signers(t *testing.T) map[string]*flatpkgtest.Authority {
	t.Helper()
	authorityOnce.Do(func() {
		authorities = map[string]*flatpkgtest.Authority{}
		for name, team := range map[string]string{"trusted": flatpkgtest.DefaultTeam, "second": "EXAMPLE002", "untrusted": flatpkgtest.DefaultTeam} {
			a, err := flatpkgtest.NewAuthority(flatpkgtest.AuthorityOptions{Team: team})
			if err != nil {
				authorityErr = err
				return
			}
			authorities[name] = a
		}
	})
	if authorityErr != nil {
		t.Fatal(authorityErr)
	}
	return authorities
}

var (
	pkgCatalogueSchemaOnce   sync.Once
	pkgCatalogueSchemaSource appschema.Source
	pkgCatalogueSchemaErr    error
)

func startSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	pkgCatalogueSchemaOnce.Do(func() {
		pkgCatalogueSchemaSource, pkgCatalogueSchemaErr = dbschema.Source()
	})
	if pkgCatalogueSchemaErr != nil {
		t.Fatal(pkgCatalogueSchemaErr)
	}
	return testdb.StartWithSchema(t, pkgCatalogueSchemaSource)
}

type fixture struct {
	ctx      context.Context
	h        *testdb.Harness
	service  *pkgcatalogue.Service
	owner    auth.Session
	auditor  auth.Session
	storeDir string
	signers  map[string]*flatpkgtest.Authority
}

func session(ctx context.Context, t *testing.T, h *testdb.Harness, role string) auth.Session {
	t.Helper()
	user, sid := uuid.NewString(), uuid.NewString()
	token := sha256.Sum256([]byte("token:" + sid))
	csrf := sha256.Sum256([]byte("csrf:" + sid))
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, []any{user, role}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, []any{sid, user, token[:], csrf[:]}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	return auth.Session{ID: sid, UserID: user, Scope: authz.GeneralSession}
}

func newFixture(t *testing.T, maxBytes int64) fixture {
	t.Helper()
	h := startSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	t.Cleanup(cancel)
	keys := signers(t)
	dir := t.TempDir()
	// #nosec G302 -- a directory needs its search bit; the store refuses group or world write.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := pkgcatalogue.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	service, err := pkgcatalogue.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	// The policy trusts the default authority's root for two teams; the
	// second team's synthetic authority has its own root, added too.
	policy := keys["trusted"].Policy(flatpkgtest.DefaultTeam, "EXAMPLE002")
	policy.Roots.AddCert(keys["second"].Root)
	if err := service.EnableAdmission(store, policy); err != nil {
		t.Fatal(err)
	}
	if maxBytes != 0 {
		if err := service.LowerMaxPackageBytes(maxBytes); err != nil {
			t.Fatal(err)
		}
	}
	return fixture{ctx: ctx, h: h, service: service, owner: session(ctx, t, h, "owner"), auditor: session(ctx, t, h, "auditor"), storeDir: dir, signers: keys}
}

var toolItem = pkgcatalogue.ItemInput{
	DisplayName: "Example Tool", InstallerIdentifier: "com.example.tool.pkg", PublisherTeamID: flatpkgtest.DefaultTeam,
	TargetBundleIdentifier: "com.example.tool", TargetVersionField: "CFBundleShortVersionString",
}

func (f fixture) item(t *testing.T) uuid.UUID {
	t.Helper()
	item, created, err := f.service.CreateItem(f.ctx, f.owner, toolItem)
	if err != nil || !created {
		t.Fatalf("create item = %v created=%t", err, created)
	}
	return uuid.MustParse(item.ID)
}

func (f fixture) build(t *testing.T, signer string, mutate func(*flatpkgtest.Package)) []byte {
	t.Helper()
	p := flatpkgtest.Default()
	if mutate != nil {
		mutate(&p)
	}
	raw, _, err := f.signers[signer].Build(p)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.h.MigrationPool().QueryRow(f.ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f fixture) objects(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(f.storeDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func (f fixture) readBack(t *testing.T, item uuid.UUID, revision string) []byte {
	t.Helper()
	download, err := f.service.OpenRevision(f.ctx, f.auditor, item, uuid.MustParse(revision))
	if err != nil {
		t.Fatalf("open revision: %v", err)
	}
	defer func() { _ = download.Body.Close() }()
	got, err := io.ReadAll(download.Body)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// AC1/AC2: a verified upload becomes an immutable revision carrying the
// verdict's identity, served back byte for byte; the same bytes replay the
// same revision; changed bytes at the same version are a new revision.
func TestAdmissionRecordsVerifiedRevisionsAndServesTheExactBytes(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	item := f.item(t)
	first := f.build(t, "trusted", nil)
	digest := sha256.Sum256(first)
	revision, created, err := f.service.AdmitRevision(f.ctx, f.owner, item, bytes.NewReader(first), -1, &digest)
	if err != nil || !created {
		t.Fatalf("admit = %v created=%t", err, created)
	}
	if revision.Number != 1 || revision.PackageSHA256 != hex.EncodeToString(digest[:]) || revision.PackageSize != int64(len(first)) ||
		revision.InstallerVersion != "1.2.3" || revision.TargetVersion != "1.2.3" || revision.Signer.TeamID != flatpkgtest.DefaultTeam ||
		revision.Verification.VerifierVersion != "flatpkg.v1" || revision.Verification.PolicyVersion != "synthetic-test-policy.v1" ||
		revision.Approval != nil || revision.Active || revision.AdmittedByUserID != f.owner.UserID {
		t.Fatalf("revision = %+v", revision)
	}
	leaf := sha256.Sum256(f.signers["trusted"].Leaf.Raw)
	if revision.Signer.LeafSHA256 != hex.EncodeToString(leaf[:]) {
		t.Fatalf("signer leaf = %s", revision.Signer.LeafSHA256)
	}
	if got := f.readBack(t, item, revision.ID); !bytes.Equal(got, first) {
		t.Fatal("read back bytes differ from the accepted upload")
	}

	replay, created, err := f.service.AdmitRevision(f.ctx, f.owner, item, bytes.NewReader(first), -1, nil)
	if err != nil || created || replay.ID != revision.ID {
		t.Fatalf("replay = %v created=%t id=%s, want revision %s", err, created, replay.ID, revision.ID)
	}

	second := f.build(t, "trusted", func(p *flatpkgtest.Package) {
		p.Payload = []byte("inert fixture payload, rebuilt: same version, different bytes\n")
	})
	changed, created, err := f.service.AdmitRevision(f.ctx, f.owner, item, bytes.NewReader(second), -1, nil)
	if err != nil || !created {
		t.Fatalf("changed bytes = %v created=%t", err, created)
	}
	secondDigest := sha256.Sum256(second)
	if changed.Number != 2 || changed.ID == revision.ID || changed.PackageSHA256 != hex.EncodeToString(secondDigest[:]) || changed.TargetVersion != "1.2.3" {
		t.Fatalf("changed revision = %+v", changed)
	}
	if got := f.readBack(t, item, revision.ID); !bytes.Equal(got, first) {
		t.Fatal("the first revision no longer resolves to its own bytes")
	}
	if got := f.readBack(t, item, changed.ID); !bytes.Equal(got, second) {
		t.Fatal("the second revision does not resolve to its own bytes")
	}
	detail, err := f.service.ReadItem(f.ctx, f.auditor, item, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.Revisions) != 2 || detail.Revisions[0].ID != changed.ID || detail.Revisions[1].ID != revision.ID || detail.NextRevisionsBefore != nil {
		t.Fatalf("revision history = %+v", detail.Revisions)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.revision-admitted' AND subject_id=$1 AND actor_user_id=$2`, item, f.owner.UserID); n != 2 {
		t.Fatalf("admission audits = %d, want 2 (the replay adds none)", n)
	}
	if objects := f.objects(t); len(objects) != 2 {
		t.Fatalf("stored objects = %v, want the two verified objects and no quarantine", objects)
	}

	// A stored object damaged after admission fails closed rather than
	// serving other bytes.
	name := f.storeDir + "/" + hex.EncodeToString(digest[:])
	if err := os.Chmod(name, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, append(bytes.Clone(first[:len(first)-1]), first[len(first)-1]^1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.OpenRevision(f.ctx, f.auditor, item, uuid.MustParse(revision.ID)); !errors.Is(err, pkgcatalogue.ErrObjectUnavailable) {
		t.Fatalf("damaged object = %v, want ErrObjectUnavailable", err)
	}
}

// AC1: invalid uploads publish no revision and no object, and are audited
// with a closed reason. The tampered archive carries its own correct digest.
func TestRefusedUploadsPublishNothing(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 64<<10)
	item := f.item(t)
	valid, layout, err := f.signers["trusted"].Build(flatpkgtest.Default())
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(valid)
	tampered[layout.HeapStart+layout.PayloadOffset] ^= 0x20
	tamperedDigest := sha256.Sum256(tampered)
	wrongDigest := sha256.Sum256([]byte("not these bytes"))
	for _, test := range []struct {
		name     string
		raw      []byte
		declared *[32]byte
		reason   string
	}{
		{"tampered payload with its own digest", tampered, &tamperedDigest, "integrity"},
		{"untrusted root", f.build(t, "untrusted", nil), nil, "trust"},
		{"trusted team that is not the item's publisher", f.build(t, "second", nil), nil, "publisher"},
		{"another installer", f.build(t, "trusted", func(p *flatpkgtest.Package) { p.Identifier = "com.example.other.pkg" }), nil, "identity"},
		{"app bundle missing", f.build(t, "trusted", func(p *flatpkgtest.Package) { p.OmitBundle = true }), nil, "target"},
		{"declared digest mismatch", valid, &wrongDigest, "declared-digest"},
		{"over the size bound", bytes.Repeat([]byte{1}, 64<<10+1), nil, "size"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, err := f.service.AdmitRevision(f.ctx, f.owner, item, bytes.NewReader(test.raw), -1, test.declared)
			var refused pkgcatalogue.RefusedError
			if !errors.As(err, &refused) || refused.Reason != test.reason {
				t.Fatalf("admit = %v, want refusal %q", err, test.reason)
			}
			if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND subject_id=$1 AND data->>'reason'=$2`, item, test.reason); n != 1 {
				t.Fatalf("refusal audits for %q = %d, want 1", test.reason, n)
			}
		})
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_package_catalogue_revisions`); n != 0 {
		t.Fatalf("revisions after refusals = %d, want 0", n)
	}
	if objects := f.objects(t); len(objects) != 0 {
		t.Fatalf("stored objects after refusals = %v, want none", objects)
	}
	var recorded string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT data->>'packageSha256' FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND data->>'reason'='integrity'`).Scan(&recorded); err != nil || recorded != hex.EncodeToString(tamperedDigest[:]) {
		t.Fatalf("integrity refusal digest = %q, %v", recorded, err)
	}
}

// AC2: approval names the exact revision and digest; promotion moves the
// active pointer only to an approved revision, atomically, with history.
func TestPromotionMovesOnlyToAnApprovedExactRevision(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	item := f.item(t)
	admit := func(payload string, version string) pkgcatalogue.Revision {
		raw := f.build(t, "trusted", func(p *flatpkgtest.Package) { p.Payload, p.Version, p.ShortVersion = []byte(payload), version, version })
		revision, _, err := f.service.AdmitRevision(f.ctx, f.owner, item, bytes.NewReader(raw), -1, nil)
		if err != nil {
			t.Fatal(err)
		}
		return revision
	}
	digestOf := func(r pkgcatalogue.Revision) [32]byte {
		var d [32]byte
		raw, _ := hex.DecodeString(r.PackageSHA256)
		copy(d[:], raw)
		return d
	}
	one := admit("inert payload one\n", "1.0")
	if _, err := f.service.PromoteRevision(f.ctx, f.owner, item, uuid.MustParse(one.ID), digestOf(one)); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("promote unapproved = %v, want ErrConflict", err)
	}
	if _, err := f.service.ApproveRevision(f.ctx, f.owner, item, uuid.MustParse(one.ID), sha256.Sum256([]byte("other"))); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("approve with another digest = %v, want ErrConflict", err)
	}
	approved, err := f.service.ApproveRevision(f.ctx, f.owner, item, uuid.MustParse(one.ID), digestOf(one))
	if err != nil || approved.Approval == nil || approved.Approval.ByUserID != f.owner.UserID {
		t.Fatalf("approve = %+v, %v", approved, err)
	}
	if again, err := f.service.ApproveRevision(f.ctx, f.owner, item, uuid.MustParse(one.ID), digestOf(one)); err != nil || !again.Approval.At.Equal(approved.Approval.At) {
		t.Fatalf("approval replay = %+v, %v", again, err)
	}
	active, err := f.service.PromoteRevision(f.ctx, f.owner, item, uuid.MustParse(one.ID), digestOf(one))
	if err != nil || active.ActiveRevision == nil || active.ActiveRevision.ID != one.ID || active.ActiveRevision.TargetVersion != "1.0" {
		t.Fatalf("promote = %+v, %v", active, err)
	}
	two := admit("inert payload two\n", "2.0")
	if item2, err := f.service.PromoteRevision(f.ctx, f.owner, item, uuid.MustParse(two.ID), digestOf(two)); !errors.Is(err, pkgcatalogue.ErrConflict) || item2.ActiveRevision != nil {
		t.Fatalf("promote second unapproved = %v", err)
	}
	if _, err := f.service.ApproveRevision(f.ctx, f.owner, item, uuid.MustParse(two.ID), digestOf(two)); err != nil {
		t.Fatal(err)
	}
	if active, err = f.service.PromoteRevision(f.ctx, f.owner, item, uuid.MustParse(two.ID), digestOf(two)); err != nil || active.ActiveRevision.ID != two.ID {
		t.Fatalf("promote second = %+v, %v", active, err)
	}
	if _, err := f.service.PromoteRevision(f.ctx, f.owner, item, uuid.MustParse(two.ID), digestOf(two)); err != nil {
		t.Fatalf("promotion replay = %v", err)
	}
	detail, err := f.service.ReadItem(f.ctx, f.auditor, item, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(detail.Promotions) != 2 || detail.Promotions[0].RevisionID != two.ID || detail.Promotions[0].PreviousRevisionID == nil || *detail.Promotions[0].PreviousRevisionID != one.ID || detail.Promotions[1].PreviousRevisionID != nil {
		t.Fatalf("promotion history = %+v", detail.Promotions)
	}
	if !detail.Revisions[0].Active || detail.Revisions[1].Active {
		t.Fatalf("active flags = %t %t", detail.Revisions[0].Active, detail.Revisions[1].Active)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type IN ('mdm.package-catalogue.revision-approved','mdm.package-catalogue.revision-promoted')`, item); n != 4 {
		t.Fatalf("approval and promotion audits = %d, want 4 (replays add none)", n)
	}

	// The database holds the same rules for the application role.
	app := f.h.ApplicationPool()
	three := admit("inert payload three\n", "3.0")
	for _, test := range []struct {
		name, sql string
		args      []any
		code      string
	}{
		{"activate unapproved", `UPDATE mdm_package_catalogue_items SET active_revision_id=$2 WHERE id=$1`, []any{item, three.ID}, "23514"},
		{"re-approve", `UPDATE mdm_package_catalogue_revisions SET approved_at=clock_timestamp() WHERE id=$1`, []any{one.ID}, "23514"},
		{"rewrite bytes", `UPDATE mdm_package_catalogue_revisions SET package_sha256=$2 WHERE id=$1`, []any{one.ID, make([]byte, 32)}, "42501"},
		{"delete revision", `DELETE FROM mdm_package_catalogue_revisions WHERE id=$1`, []any{one.ID}, "42501"},
		{"activate an unknown revision", `UPDATE mdm_package_catalogue_items SET active_revision_id=$2 WHERE id=$1`, []any{item, uuid.New()}, "23514"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := app.Exec(f.ctx, test.sql, test.args...)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != test.code {
				t.Fatalf("%s = %v, want SQLSTATE %s", test.name, err, test.code)
			}
		})
	}
}

type countingReader struct{ read int }

func (r *countingReader) Read(p []byte) (int, error) { r.read += len(p); return 0, io.EOF }

// Authority comes first: a session without software.manage cannot add an
// item, and its upload is refused before a byte is read. fleet.read reads.
// Package delivery is routine (#1550): software.manage on the normal
// signed-in session, with no proof-age window.
func TestCatalogueMutationsNeedSoftwareManage(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 0)
	if _, _, err := f.service.CreateItem(f.ctx, f.auditor, toolItem); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Fatalf("auditor create = %v, want ErrForbidden", err)
	}
	item := f.item(t)
	body := &countingReader{}
	if _, _, err := f.service.AdmitRevision(f.ctx, f.auditor, item, body, -1, nil); !errors.Is(err, pkgcatalogue.ErrForbidden) || body.read != 0 {
		t.Fatalf("auditor upload = %v after reading %d bytes, want ErrForbidden before reading", err, body.read)
	}
	stale := f.owner
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - interval '2 days' WHERE id=$1`, stale.ID); err != nil {
		t.Fatal(err)
	}
	// Two days after the sign-in the upload is still authorised: it
	// gets past authority and is judged on its (empty) body.
	if _, _, err := f.service.AdmitRevision(f.ctx, stale, item, &countingReader{}, -1, nil); errors.Is(err, pkgcatalogue.ErrForbidden) || !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("owner upload two days after sign-in = %v, want authorised and refused only as ErrInvalid", err)
	}
	catalogue, err := f.service.ReadCatalogue(f.ctx, f.auditor)
	if err != nil || len(catalogue.Items) != 1 || catalogue.Admission.State != "available" || len(catalogue.Admission.PublisherTeams) != 2 {
		t.Fatalf("auditor read = %+v, %v", catalogue, err)
	}
	// Exact replay returns the item; changed intent for the same installer or
	// bundle is a conflict.
	if again, created, err := f.service.CreateItem(f.ctx, session(f.ctx, t, f.h, "owner"), toolItem); err != nil || created || again.ID != item.String() {
		t.Fatalf("item replay = %v created=%t", err, created)
	}
	changed := toolItem
	changed.TargetBundleIdentifier = "com.example.other"
	if _, _, err := f.service.CreateItem(f.ctx, session(f.ctx, t, f.h, "owner"), changed); !errors.Is(err, pkgcatalogue.ErrConflict) {
		t.Fatalf("same installer, other bundle = %v, want ErrConflict", err)
	}
	untrusted := toolItem
	untrusted.InstallerIdentifier, untrusted.TargetBundleIdentifier, untrusted.PublisherTeamID = "com.example.x.pkg", "com.example.x", "NOTTRUSTED"
	if _, _, err := f.service.CreateItem(f.ctx, session(f.ctx, t, f.h, "owner"), untrusted); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("untrusted publisher = %v, want ErrInvalid", err)
	}
}

// The upload bound comes from the limits file alone, and the catalogue read
// publishes it.
func TestAdmissionUsesThePublishedPackageBound(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("observation/package-catalogue-limits.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var published struct {
		PackageBytes int64 `json:"packageBytes"`
	}
	if err := json.Unmarshal(raw, &published); err != nil || published.PackageBytes <= 0 {
		t.Fatalf("limits file = %s, %v", raw, err)
	}
	f := newFixture(t, 0)
	catalogue, err := f.service.ReadCatalogue(f.ctx, f.auditor)
	if err != nil || catalogue.Admission.MaxPackageBytes != published.PackageBytes {
		t.Fatalf("published bound = %d, %v; want %d from the limits file", catalogue.Admission.MaxPackageBytes, err, published.PackageBytes)
	}
}

// A declared length above the bound is refused before any byte is read.
func TestAdmissionRefusesADeclaredLengthAboveTheBound(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 64<<10)
	item := f.item(t)
	body := &countingReader{}
	_, _, err := f.service.AdmitRevision(f.ctx, f.owner, item, body, 64<<10+1, nil)
	var refused pkgcatalogue.RefusedError
	if !errors.As(err, &refused) || refused.Reason != "size" || body.read != 0 {
		t.Fatalf("admit = %v after reading %d bytes, want a size refusal before reading", err, body.read)
	}
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.package-catalogue.revision-refused' AND data->>'reason'='size'`); n != 1 {
		t.Fatalf("size refusal audits = %d, want 1", n)
	}
}

// Default off: without storage and a trust policy nothing can be added.
func TestAdmissionIsOffUntilEnabled(t *testing.T) {
	t.Parallel()
	h := startSchema(t)
	ctx := t.Context()
	service, err := pkgcatalogue.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	owner := session(ctx, t, h, "owner")
	if _, _, err := service.CreateItem(ctx, owner, toolItem); !errors.Is(err, pkgcatalogue.ErrAdmissionUnavailable) {
		t.Fatalf("create = %v, want ErrAdmissionUnavailable", err)
	}
	if _, _, err := service.AdmitRevision(ctx, owner, uuid.New(), &countingReader{}, -1, nil); !errors.Is(err, pkgcatalogue.ErrAdmissionUnavailable) {
		t.Fatalf("admit = %v, want ErrAdmissionUnavailable", err)
	}
	catalogue, err := service.ReadCatalogue(ctx, owner)
	if err != nil || catalogue.Admission.State != "unavailable" || len(catalogue.Admission.PublisherTeams) != 0 {
		t.Fatalf("read = %+v, %v", catalogue, err)
	}
}
