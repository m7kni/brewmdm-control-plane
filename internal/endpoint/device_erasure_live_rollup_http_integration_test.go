package endpoint_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/packagerollup"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/inventorydb"
)

func TestDeviceErasureHTTPRefreshesLivePackageRollups(t *testing.T) {
	t.Parallel()
	runErasureHTTP(t, false)
}

func TestDeviceErasureHTTPBreaksThreeWayCycle(t *testing.T) {
	t.Parallel()
	runErasureHTTP(t, true)
}

func runErasureHTTP(t *testing.T, contended bool) {
	ctx := t.Context()
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	owner, _ := seedFirstOIDCHTTPActor(t, fixture, "owner")
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var proofGeneration int64
		if err := tx.QueryRow(ctx, `SELECT proof_generation FROM sessions WHERE id=$1`, owner.sessionID).Scan(&proofGeneration); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return auth.RecordIdentityProviderStepUpTx(ctx, tx, owner.userID, owner.sessionID, owner.identityID, proofGeneration, now)
	}); err != nil {
		t.Fatalf("record synthetic in-place step-up: %v", err)
	}

	const retiredName = "Synthetic retired rollup endpoint"
	older := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	newer := older.Add(time.Minute)
	target, survivor := uuid.New(), uuid.New()
	if bytes.Compare(target[:], survivor[:]) > 0 {
		target, survivor = survivor, target
	}
	seedErasureRollupInventory(t, fixture, owner.userID, survivor, "Synthetic surviving rollup endpoint", older, false, "rollup-kept", "rollup-shared")
	seedErasureRollupInventory(t, fixture, owner.userID, target, retiredName, newer, true, "rollup-gone", "rollup-shared")
	// Establish the baseline from fixture inventory. No repair runs after the POST.
	if err := inventorydb.New(pool).RebuildInventoryPackageRollups(ctx); err != nil {
		t.Fatalf("build initial package rollups: %v", err)
	}

	erasures := pool
	var gate *erasureCycleGate
	if contended {
		erasures, gate = newErasureCycleGate(t, pool)
	}
	sessions := auth.NewStore(pool)
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test", Ready: erasureHTTPReady{}, OIDCSessionAuthority: true,
		BrowserSessions: sessions,
		// As in the OIDC-only composition fixture, the startup-bound factory
		// is only mounted. Requests use the already-minted browser session.
		OIDC: &oidc.HTTPRoutesConfig{
			Sessions: sessions, ExpectedOrigin: erasureHTTPTestOrigin,
			Configuration:  oidc.NewPostgresHTTPConfiguration(pool),
			Authentication: new(oidc.StartupBoundAuthenticationFactory),
		},
		DeviceErasure: &httpapi.DeviceErasureRoutesConfig{
			Sessions: sessions, Service: device.NewErasureService(erasures, audit.NewPostgresAppender()), ExpectedOrigin: erasureHTTPTestOrigin,
		},
		PackageRollups: &httpapi.PackageRollupRoutesConfig{
			Sessions: sessions, Reads: packagerollup.NewService(pool, 20), ExpectedOrigin: erasureHTTPTestOrigin,
			QueryUTF8Bytes: 1024, ResponseBytes: 1 << 20,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	requestWithContext := func(requestCtx context.Context, method, path string, body io.Reader) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(requestCtx, method, path, body)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", erasureHTTPTestOrigin)
		}
		csrf := base64.RawURLEncoding.EncodeToString(owner.csrf)
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(owner.token), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	request := func(method, path string, body io.Reader) *httptest.ResponseRecorder {
		return requestWithContext(ctx, method, path, body)
	}
	packageAt := func(token string, installed, outdated uint64, installation packagerollup.Installation, asOf time.Time) packagerollup.Package {
		return packagerollup.Package{
			Kind: "formula", Identity: "homebrew/core/" + token, DevicesInstalled: installed,
			OutdatedDevices: outdated, Installation: installation, AsOf: asOf,
		}
	}
	assertLive := func(stage string, want ...packagerollup.Package) {
		t.Helper()
		w := request(http.MethodGet, "/api/v1/inventory/homebrew/package-rollups?kind=formula", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("live package rollups %s: status=%d, body=%s", stage, w.Code, w.Body.String())
		}
		var got packagerollup.Page
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode live package rollups %s: %v", stage, err)
		}
		if got.Truncated || !slices.EqualFunc(got.Items, want, func(a, b packagerollup.Package) bool {
			a.AsOf, b.AsOf = a.AsOf.UTC(), b.AsOf.UTC()
			return a == b
		}) {
			t.Errorf("live package rollups %s: got %+v (truncated=%t), want %+v", stage, got.Items, got.Truncated, want)
		}
	}
	kept := packageAt("rollup-kept", 1, 0, packagerollup.InstallationTransitive, older)
	assertLive("before erasure",
		packageAt("rollup-gone", 1, 1, packagerollup.InstallationExplicit, newer), kept,
		packageAt("rollup-shared", 2, 1, packagerollup.InstallationExplicit, newer))

	exporter, err := export.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	history, err := exporter.Create(ctx, owner.userID.String(), "rollup-before-erasure", export.PackageRollups)
	if err != nil || history.RowCount != 3 {
		t.Fatalf("materialise identifier-free rollup history: rows=%d, err=%v", history.RowCount, err)
	}
	type stored struct {
		export.Artifact
		content []byte
	}
	readHistory := func(format string) stored {
		t.Helper()
		artifact, err := exporter.Open(ctx, owner.userID.String(), history.ID, format)
		if err != nil {
			t.Fatalf("open historical rollups as %s: %v", format, err)
		}
		var file bytes.Buffer
		if err := artifact.WriteTo(ctx, &file); err != nil {
			t.Fatalf("read historical rollups as %s: %v", format, err)
		}
		if !bytes.Contains(file.Bytes(), []byte("rollup-gone")) || bytes.Contains(file.Bytes(), []byte(target.String())) {
			t.Fatalf("historical %s should contain the old aggregate, not an endpoint ID", format)
		}
		return stored{artifact, file.Bytes()}
	}
	oldJSON, oldCSV := readHistory("json"), readHistory("csv")

	postCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	post := func() *httptest.ResponseRecorder {
		return requestWithContext(postCtx, http.MethodPost, "/api/v1/devices/"+target.String()+"/erase", strings.NewReader(`{"confirmDeviceName":"`+retiredName+`"}`))
	}
	var w *httptest.ResponseRecorder
	if contended {
		w = gate.exercise(postCtx, t, cancel, pool, target, survivor, post)
	} else {
		w = post()
	}
	if w.Code != http.StatusOK {
		t.Fatalf("mounted erasure: status=%d, body=%s", w.Code, w.Body.String())
	}
	assertLive("immediately after erasure", kept,
		packageAt("rollup-shared", 1, 0, packagerollup.InstallationTransitive, older))
	// The direct inventory read distinguishes stale totals from an erasure that
	// failed to remove the source rows.
	w = request(http.MethodGet, "/api/v1/inventory/homebrew/package-rollups/detail?kind=formula&identity=homebrew/core/rollup-shared", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("shared package detail after erasure: status=%d, body=%s", w.Code, w.Body.String())
	}
	var detail packagerollup.Detail
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode shared package detail: %v", err)
	}
	if detail.Truncated || len(detail.Devices) != 1 || detail.Devices[0].DeviceID != survivor.String() {
		t.Errorf("shared package detail after erasure should name only the survivor: %s", w.Body.String())
	}
	if got := erasedEvents(t, fixture); got != 1 {
		t.Fatalf("device.erased events = %d, want 1", got)
	}
	// Rollups contain no identifiers. Keep the aggregate for fleet readers,
	// but never authorise it from an incomplete set of surviving contributors.
	var indexed int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM materialized_export_devices WHERE export_id=$1`, history.ID).Scan(&indexed); err != nil || indexed != 0 {
		t.Fatalf("historical rollup contributor index after erasure: %d, %v", indexed, err)
	}
	for _, old := range []stored{oldJSON, oldCSV} {
		got := readHistory(old.Format)
		if !bytes.Equal(got.content, old.content) || !got.Job.ExpiresAt.Equal(old.Job.ExpiresAt) {
			t.Errorf("historical %s bytes or expiry changed after erasure", old.Format)
		}
	}
}

func seedErasureRollupInventory(t *testing.T, fixture *preauthorizedEnrollmentFixture, ownerID, deviceID uuid.UUID, name string, at time.Time, revoked bool, tokens ...string) {
	t.Helper()
	ctx := t.Context()
	pool := fixture.harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
		(id,name,platform,homebrew_prefix,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,revoked_at)
		VALUES ($1,$2,'macos','/opt/homebrew','test',CASE WHEN $5 THEN 'revoked' ELSE 'active' END,$3,$4,
		        CASE WHEN $5 THEN $4::timestamptz ELSE NULL END)`, deviceID, name, ownerID, at, revoked); err != nil {
		t.Fatalf("seed synthetic endpoint: %v", err)
	}
	if _, err := pool.Exec(ctx, `WITH descriptor AS (
		INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
		VALUES ($1,$3,'gzip',1,$4) RETURNING device_id,evidence_digest
	), observation AS (
		INSERT INTO homebrew_inventory_observations
		(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,
		 agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
		SELECT device_id,$2,$4,$4,$4,$4,'1.0.0','1.0.0','synthetic',evidence_digest,true,'baseline' FROM descriptor
		RETURNING device_id,observation_id
	)
	INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
	SELECT device_id,'formula','homebrew/core',token,observation_id,$4,
	       jsonb_build_object('outdated',$5::boolean,'installed',jsonb_build_array(jsonb_build_object('version','1','installedOnRequest',$5::boolean)))
	FROM observation CROSS JOIN unnest($6::text[]) AS packages(token)`, deviceID, uuid.New(), fixedDigest(0x42), at, revoked, tokens); err != nil {
		t.Fatalf("seed synthetic current packages: %v", err)
	}
}
