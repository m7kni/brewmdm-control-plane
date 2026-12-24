package fleetbrewfilesuite

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
)

func proveVersionLockComparison(ctx context.Context, t *testing.T, pool *pgxpool.Pool, router http.Handler, origin string, owner auth.Session, credentials auth.SessionCredentials, grant apitoken.Minted) {
	t.Helper()
	from, to, corrupt, oversized := seedComparisonManifests(ctx, t, pool, owner.UserID)
	const path = "/api/v1/version-locks"
	pair := func(a, b string) string { return path + "?from=" + a + "&to=" + b }
	browser := func(target string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		return r
	}
	serve := func(r *http.Request, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("manifest comparison HTTP %d, want %d and no-store, got %q", w.Code, status, w.Header().Get("Cache-Control"))
		}
		return strings.TrimSpace(w.Body.String())
	}
	// Take the snapshot after the ordinary browser list, which retains its normal renewal.
	if list := serve(browser(path), http.StatusOK); !strings.Contains(list, `"manifestDigest":"`+from+`"`) {
		t.Fatal("queryless list lost the original manifest projection")
	}
	before := comparisonFixtureState(ctx, t, pool, owner.ID, grant.Token.ID)
	got := serve(browser(pair(from, to)), http.StatusOK)
	const want = `{"items":[{"identity":"homebrew/core/added","kind":"added","from":null,"to":{"version":"2.0","revision":"0"}},{"identity":"homebrew/core/removed","kind":"removed","from":{"version":"3.0","revision":"0"},"to":null},{"identity":"homebrew/core/revision","kind":"changed","from":{"version":"1.0","revision":"0"},"to":{"version":"1.0","revision":"18446744073709551615"}},{"identity":"homebrew/core/version","kind":"changed","from":{"version":"10.0","revision":"0"},"to":{"version":"2.0","revision":"0"}}]}`
	if got != want {
		t.Fatalf("manifest projection differs: %s", got)
	}
	if got := serve(browser(pair(from, from)), http.StatusOK); got != `{"items":[]}` {
		t.Fatalf("identical comparator returned differences: %s", got)
	}
	for _, bad := range []string{path + "?from=" + from, pair(strings.Repeat("A", 64), to), pair(from, to) + "&to=" + to, pair(from, to) + "&extra=1"} {
		serve(browser(bad), http.StatusBadRequest)
	}
	for _, bad := range []string{strings.Repeat("e", 64), corrupt, oversized} {
		if got := serve(browser(pair(from, bad)), http.StatusServiceUnavailable); strings.Contains(got, `"items"`) {
			t.Fatalf("comparison disclosed a partial result: %s", got)
		}
	}
	noCookie := browser(pair(from, to))
	noCookie.Header.Del("Cookie")
	serve(noCookie, http.StatusUnauthorized)
	csrf := browser(pair(from, to))
	csrf.Header.Set("X-CSRF-Token", "unmatched")
	serve(csrf, http.StatusUnauthorized)
	wrongTransport := browser(pair(from, to))
	wrongTransport.Header.Set("Sec-Fetch-Site", "cross-site")
	serve(wrongTransport, http.StatusBadRequest)
	wrongOrigin := browser(pair(from, to))
	wrongOrigin.Header.Set("Origin", "https://other.example.test")
	serve(wrongOrigin, http.StatusBadRequest)
	if after := comparisonFixtureState(ctx, t, pool, owner.ID, grant.Token.ID); before != after {
		t.Fatal("comparison changed domain, browser session or bearer use state")
	}
	bearer := httptest.NewRequest(http.MethodGet, pair(from, to), nil)
	bearer.Header.Set("Authorization", "Bearer "+grant.Secret)
	if got := serve(bearer, http.StatusOK); got != want {
		t.Fatalf("the credential's comparison differs from its Owner's: %s", got)
	}
}

func seedComparisonManifests(ctx context.Context, t *testing.T, pool *pgxpool.Pool, actor string) (from, to, corrupt, oversized string) {
	t.Helper()
	brewfile := uuid.New()
	source, err := hex.DecodeString(strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO brewfiles(id,name,source,source_digest,created_by_user_id,created_at,updated_at)
		VALUES($1,'Comparison fixture','{}',$2,$3,now(),now())`, brewfile, source, actor); err != nil {
		t.Fatal(err)
	}
	fixture := func(name, version string) versionlock.Formula {
		return versionlock.Formula{Identity: "homebrew/core/" + name, Version: version, Bottles: []versionlock.Bottle{{OS: "macos", Architecture: "arm64", Tag: "fixture", UpstreamSHA256: strings.Repeat("b", 64)}}}
	}
	write := func(snapshot string, formulae []versionlock.Formula) string {
		t.Helper()
		manifest := versionlock.Manifest{
			SchemaID: versionlock.ManifestSchemaID, SchemaVersion: 1, ManifestID: uuid.NewString(),
			CreatedAt: "2026-08-28T00:00:00Z", GeneratorVersion: "fixture", BrewfileSourceDigest: strings.Repeat("a", 64),
			Snapshot: versionlock.Snapshot{ID: snapshot, TapCommit: "fixture"}, Platforms: []versionlock.Platform{{OS: "macos", Architecture: "arm64"}}, Formulae: formulae,
		}
		raw, digest, err := versionlock.CanonicalManifest(manifest)
		if err != nil {
			t.Fatal(err)
		}
		const insert = `INSERT INTO version_lock_manifests(manifest_id,brewfile_id,source_digest,snapshot_id,manifest_digest,canonical_document,created_by_user_id,created_at)
		VALUES($1,$2,$3,$4,decode($5,'hex'),$6,$7,now())`
		if _, err := pool.Exec(ctx, insert, manifest.ManifestID, brewfile, source, snapshot, digest, raw, actor); err != nil {
			t.Fatal(err)
		}
		if snapshot == "from-fixture" {
			corrupt = strings.Repeat("c", 64)
			if _, err := pool.Exec(ctx, insert, uuid.New(), brewfile, source, "corrupt-fixture", corrupt, raw, actor); err != nil {
				t.Fatal(err)
			}
		}
		return digest
	}
	metadata := fixture("metadata-only", "1.0")
	from = write("from-fixture", []versionlock.Formula{fixture("version", "10.0"), metadata, fixture("removed", "3.0"), fixture("revision", "1.0")})
	metadata.Dependencies = []string{"homebrew/core/revision"}
	metadata.Bottles[0].Tag = "different-tag"
	revision := fixture("revision", "1.0")
	revision.Revision = ^uint64(0)
	to = write("to-fixture", []versionlock.Formula{revision, fixture("version", "2.0"), metadata, fixture("added", "2.0")})
	// Keep this document canonical with a correct digest and the same formulae.
	// Without the SQL bound it would return a small, successful comparison.
	if err := pool.QueryRow(ctx, `WITH fixture AS (
		SELECT brewfile_id, source_digest, snapshot_id, created_by_user_id,
			convert_to(replace(replace(convert_from(canonical_document,'UTF8'),manifest_id::text,$1::uuid::text),
				'"tapCommit":"fixture"','"tapCommit":"' || repeat('x',$3::integer) || '"'),'UTF8') AS document
		FROM version_lock_manifests WHERE manifest_digest=decode($2,'hex')
	)
	INSERT INTO version_lock_manifests(manifest_id,brewfile_id,source_digest,snapshot_id,manifest_digest,canonical_document,created_by_user_id,created_at)
	SELECT $1,brewfile_id,source_digest,snapshot_id,sha256(document),document,created_by_user_id,now() FROM fixture
	RETURNING encode(manifest_digest,'hex')`, uuid.New(), from, adminapi.VersionLockSignedDocumentBytes()).Scan(&oversized); err != nil {
		t.Fatal(err)
	}
	return from, to, corrupt, oversized
}

func comparisonFixtureState(ctx context.Context, t *testing.T, pool *pgxpool.Pool, session, token string) string {
	t.Helper()
	var state string
	if err := pool.QueryRow(ctx, `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(m)-'canonical_document' || jsonb_build_object('contents',encode(sha256(canonical_document),'hex')) ORDER BY manifest_id) FROM version_lock_manifests m),
		(SELECT jsonb_agg(to_jsonb(b) ORDER BY id) FROM brewfiles b),
		(SELECT count(*) FROM version_lock_promotion_diffs), (SELECT count(*) FROM version_lock_assignments),
		(SELECT count(*) FROM version_lock_application_receipts), (SELECT count(*) FROM version_lock_signed_application_receipts),
		(SELECT count(*) FROM policy_effective_bundles), (SELECT count(*) FROM policy_baselines), (SELECT count(*) FROM audit_events),
		(SELECT jsonb_build_array(last_seen_at,idle_expires_at,absolute_expires_at) FROM sessions WHERE id=$1),
		(SELECT jsonb_build_array(last_used_at,rate_window_started_at,rate_window_requests) FROM api_tokens WHERE id=$2),
		(SELECT count(*) FROM api_token_audit_events WHERE actor_token_id=$2)
	)::text`, session, token).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}
