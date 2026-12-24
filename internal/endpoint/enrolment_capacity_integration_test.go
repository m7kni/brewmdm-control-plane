package endpoint_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

// A server has no fixed number of devices. The fleet here is larger than every
// whole-server count that enrolment has had, so a fixed count that comes back
// fails this test.
func TestEnrolmentHasNoFixedDeviceCount(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	const fleet = 5000
	if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `
		INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		SELECT gen_random_uuid(),'Fleet Mac '||number,'test','active',gen_random_uuid(),clock_timestamp(),'macos','/opt/homebrew'
		FROM generate_series(1,$1::integer) AS number`, fleet); err != nil {
		t.Fatal(err)
	}
	host := *newClaimingMac(t, newClaimRouter(t, fixture), "")
	ready := readyLinuxCompletion(t, host, mintLinuxTokens(t, fixture, 1)[0].Capability, "one more device")
	response := ready.host.complete(t, ready.answer, ready.submission)
	if response.Code != http.StatusOK {
		t.Fatalf("device %d enrolment = %d %s, want 200", fleet+1, response.Code, response.Body)
	}
	wantReceiptV2(t, response, ready.answer.ClaimID, ready.name, "issued", ready.issued)
}

// An agent ends its enrolment on a 401 and tries again on a 503. Not getting the
// enrolment lock says nothing about the device's credentials, so it is a 503, and
// the same submission enrols the device once the lock is free.
func TestEnrolmentThatCannotTakeTheLockIsRetryable(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	open := newClaimRouter(t, fixture)
	ready := readyLinuxCompletion(t, *newClaimingMac(t, open, ""), mintLinuxTokens(t, fixture, 1)[0].Capability, "waiting device")

	poolConfig := fixture.harness.ApplicationPool().Config()
	poolConfig.ConnConfig.RuntimeParams["lock_timeout"] = "250ms"
	pool, err := pgxpool.NewWithConfig(t.Context(), poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	config, err := httpapi.NewAgentRoutesConfig(pool, audit.NewPostgresAppender(), testEnrollmentPolicyRecorder(), erasureHTTPTestOrigin)
	if err != nil {
		t.Fatal(err)
	}
	config.PreauthorizedClaims = newReusablePrepareService(t, fixture)
	impatient := chi.NewRouter()
	if err := httpapi.MountAgentRoutes(impatient, config); err != nil {
		t.Fatal(err)
	}

	holder, err := fixture.harness.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('account-endpoints', 0))`); err != nil {
		t.Fatal(err)
	}
	ready.host.router = impatient
	if response := ready.host.complete(t, ready.answer, ready.submission); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("enrolment without the lock = %d %s, want 503", response.Code, response.Body)
	}
	if err := holder.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	ready.enrol(t)
}
