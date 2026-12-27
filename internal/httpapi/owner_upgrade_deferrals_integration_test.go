package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

func TestOwnerReadsUpgradeDeferralsUnderOIDCSessionAuthority(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	credentials := removalBrowserCredentials(f)
	admin := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	admin(`UPDATE sessions SET fresh_at = clock_timestamp() - interval '30 minutes' WHERE id = $1`, f.owner.ID)
	pool := f.h.ApplicationPool()
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "upgrade-safety-test", Ready: fleetHTTPReady{}, OIDCSessionAuthority: true,
		OwnerWaveTwo: &OwnerWaveTwoRoutesConfig{
			Sessions: auth.NewStore(pool), Reads: ownerread.NewService(pool, 2, 1<<20),
			Activation: f.policy, Compliance: ownerWaveTwoServiceStub{}, ExpectedOrigin: endpointTestOrigin,
			CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	read := func(change func(*http.Request)) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, endpointTestOrigin+"/api/v1/policy/upgrade-deferrals", nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
		if change != nil {
			change(request)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	type reportPage struct {
		Items []struct {
			DeferralID              string     `json:"deferralId"`
			DeviceID                string     `json:"deviceId"`
			DeviceName              string     `json:"deviceName"`
			PackageKind             string     `json:"packageKind"`
			PackageIdentity         string     `json:"packageIdentity"`
			TargetVersion           string     `json:"targetVersion"`
			DeadlineAt              *time.Time `json:"deadlineAt"`
			DeadlineDisposition     string     `json:"deadlineDisposition"`
			State                   string     `json:"state"`
			DeferralCount           int        `json:"deferralCount"`
			BlockingProcessEvidence string     `json:"blockingProcessEvidence"`
			OfferLeaseElapsed       *bool      `json:"offerLeaseElapsed"`
			AcceptedAt              time.Time  `json:"acceptedAt"`
		} `json:"items"`
		Truncated bool      `json:"truncated"`
		AsOf      time.Time `json:"asOf"`
	}
	page := func() reportPage {
		t.Helper()
		response := read(nil)
		var got reportPage
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &got) != nil || got.Items == nil {
			t.Fatalf("upgrade deferrals: %d %s", response.Code, response.Body.String())
		}
		return got
	}
	device := f.endpoint()
	if got := page(); len(got.Items) != 0 || got.Truncated {
		t.Fatalf("unreported device has a projection: %+v", got)
	} else if got.AsOf.IsZero() {
		t.Fatal("empty read did not carry its server observation time")
	}
	if response := read(func(request *http.Request) { request.Header.Del("X-CSRF-Token") }); response.Code != http.StatusUnauthorized {
		t.Fatalf("missing CSRF: %d %s", response.Code, response.Body.String())
	}
	if response := read(func(request *http.Request) { request.Header.Set("Authorization", "Bearer fixture") }); response.Code != http.StatusBadRequest {
		t.Fatalf("browser-only read accepted an Authorization header: %d %s", response.Code, response.Body.String())
	}

	var accepted time.Time
	if err := pool.QueryRow(f.ctx, `SELECT date_trunc('second', statement_timestamp())`).Scan(&accepted); err != nil {
		t.Fatal(err)
	}
	deadline := accepted.Add(72 * time.Hour)
	const packageID = "homebrew/core/hello"
	// Seed accepted chain heads to exercise the Owner projection, not offer
	// admission. Ingestion and offer binding have their own integration cases.
	seed := func(endpoint, version, state string, deadlineAt *time.Time, received time.Time, leaseEnd *time.Time) string {
		t.Helper()
		id, operation, attempt := uuid.NewString(), uuid.New(), uuid.New()
		offerDigest := digestOf(id)
		if leaseEnd != nil {
			// As in the offer-binding fixture, the ordinary operation parents are not
			// under test. Only the retained attempt and its immutable lease are read.
			tx, err := f.h.AdminPool().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			if _, err := tx.Exec(f.ctx, `SET LOCAL session_replication_role = replica`); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(f.ctx, `INSERT INTO operation_delivery_attempts
				(id, operation_id, endpoint_id, attempt_number, offer_digest, offer_json, state, offered_at, lease_expires_at)
				VALUES ($1,$2,$3,1,$4,'{}','offered',$5,$6)`, attempt, operation, endpoint, offerDigest, accepted.Add(-2*time.Hour), leaseEnd); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
		var deadlineSeconds any
		if deadlineAt != nil {
			deadlineSeconds = deadlineAt.Unix()
		}
		if _, err := pool.Exec(f.ctx, `INSERT INTO upgrade_safety_deferrals
			(deferral_id, device_id, operation_id, delivery_attempt_id, offer_digest,
			 policy_effective_revision, policy_authenticated_envelope_digest, package_kind,
			 package_identity, target_version, upgrade_requirement_id, deadline_at,
			 deadline_disposition, state, deferral_count, sequence, status_digest, accepted_at)
			VALUES ($1,$2,$3,$4,$5,1,$12,'formula',$6,$7,$8,$9,'not-reached',$10,1,1,$12,$11)`,
			id, endpoint, operation, attempt, base64.RawURLEncoding.EncodeToString(offerDigest), packageID, version, uuid.New(), deadlineSeconds, state, received, strings.Repeat("a", 43)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	seed(device, "1.0", "deferred-quiet-hours", nil, accepted.Add(-3*time.Minute), nil)
	if first := page(); len(first.Items) != 1 || first.Items[0].OfferLeaseElapsed != nil {
		t.Fatalf("missing ordinary attempt must not be treated as an unelapsed lease: %+v", first)
	} else if first.Items[0].BlockingProcessEvidence != "not-known" {
		t.Fatalf("quiet hours alone must not give a blocker observation: %+v", first)
	}
	futureLease, elapsedLease := accepted.Add(time.Hour), accepted.Add(-time.Minute)
	withoutDeadline := seed(device, "1.5", "detection-unavailable", nil, accepted.Add(-time.Minute), &futureLease)
	withDeadline := seed(device, "2.0", "deferred-blocking-process", &deadline, accepted, &elapsedLease)
	got := page()
	if len(got.Items) != 2 || !got.Truncated {
		t.Fatalf("expected the two newest accepted reports and truncation: %+v", got)
	}
	if got.AsOf.Before(accepted) || !got.AsOf.Before(futureLease) {
		t.Fatalf("expected a fresh server observation time between report acceptance and the future offer lease: %+v", got)
	}
	last, previous := got.Items[0], got.Items[1]
	if last.DeferralID != withDeadline || last.DeviceID != device || last.DeviceName == "" || last.PackageIdentity != packageID || last.PackageKind != "formula" || last.TargetVersion != "2.0" || last.State != "deferred-blocking-process" || last.DeadlineAt == nil || !last.DeadlineAt.Equal(deadline) || last.DeadlineDisposition != "not-reached" || last.DeferralCount != 1 || !last.AcceptedAt.Equal(accepted) {
		t.Fatalf("wrong deadline report: %+v", last)
	}
	if previous.DeferralID != withoutDeadline || previous.DeadlineAt != nil || previous.State != "detection-unavailable" || previous.DeferralCount != 1 {
		t.Fatalf("wrong report without a deadline: %+v", previous)
	}
	if last.BlockingProcessEvidence != "present" || previous.BlockingProcessEvidence != "detection-unavailable" {
		t.Fatalf("positive and unknown process evidence must differ despite equal deferral counts: %+v and %+v", last, previous)
	}
	if last.OfferLeaseElapsed == nil || !*last.OfferLeaseElapsed || previous.OfferLeaseElapsed == nil || *previous.OfferLeaseElapsed {
		t.Fatalf("ordinary lease elapsed independently of the reported policy deadline: %+v and %+v", last, previous)
	}

	admin(`UPDATE access_assignments SET role = 'admin' WHERE user_id= $1`, f.owner.UserID)
	if visible := page(); len(visible.Items) != 2 || visible.Items[0].DeferralID != withDeadline || visible.Items[1].DeferralID != withoutDeadline {
		t.Fatalf("Admin deferrals: %+v", visible)
	}
	admin(`UPDATE access_assignments SET role = 'operator' WHERE user_id= $1`, f.owner.UserID)
	if response := read(nil); response.Code != http.StatusForbidden {
		t.Fatalf("OIDC Operator deferral read: %d %s", response.Code, response.Body.String())
	}
}
