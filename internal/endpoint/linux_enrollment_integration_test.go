package endpoint_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
)

const linuxCustody = "root-key-file-root-signer/v1"

func mintLinuxTokens(t *testing.T, fixture *preauthorizedEnrollmentFixture, count int) []endpoint.PreauthorizedEnrollmentAuthorization {
	t.Helper()
	return mintLinuxTokensFor(t, fixture, "test", count)
}

func mintLinuxTokensFor(t *testing.T, fixture *preauthorizedEnrollmentFixture, variant string, count int) []endpoint.PreauthorizedEnrollmentAuthorization {
	t.Helper()
	owner, err := endpoint.NewPreauthorizedEnrollmentService(fixture.harness.ApplicationPool(), audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	request := preauthorizedMintRequest(fixture.groupID, count)
	request.Platform, request.EndpointUpdateVariant, request.MaximumUses, request.ExpiresAt = "linux", variant, 2, time.Now().UTC().Add(time.Hour)
	minted, err := owner.Mint(t.Context(), fixture.session, request)
	if err != nil || len(minted.Authorizations) != count {
		t.Fatalf("mint Linux tokens = %#v, %v", minted, err)
	}
	listed, err := owner.List(t.Context(), fixture.session, endpoint.PreauthorizedEnrollmentListRequest{Limit: count})
	if err != nil || len(listed.Items) != count {
		t.Fatalf("list Linux tokens = %#v, %v", listed, err)
	}
	for _, token := range append(listed.Items, minted.Authorizations...) {
		if token.Platform != "linux" || token.DeviceIdentityCustody != linuxCustody {
			t.Fatalf("Linux token = %q %q", token.Platform, token.DeviceIdentityCustody)
		}
	}
	return minted.Authorizations
}

// A Linux machine enrols over HTTP with a Linux token. Its endpoint is stored as
// Linux, and it gets no script readiness, which belongs to Macs.
func TestLinuxMachineEnrolsWithALinuxToken(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	token := mintLinuxTokens(t, fixture, 1)[0]
	router := newClaimRouter(t, fixture)
	host := newClaimingMac(t, router, token.Capability)
	answer := host.claimV3As(t, "build host", "linux", http.StatusCreated)
	if status := host.prove(t, answer); status != http.StatusNoContent {
		t.Fatalf("proof = %d, want 204", status)
	}
	// A Linux claim cannot be bound to the Mac's platform and prefix.
	if response := host.post(t, "/agent/v1/enrollment/challenges", []byte(proposalV2MacOS), answer.credentials()); response.Code != http.StatusUnauthorized {
		t.Fatalf("macOS proposal for a Linux claim = %d, want 401", response.Code)
	}
	issued := host.challengeV2(t, answer, proposalV2Linux)
	receipt := wantReceiptV2(t, host.complete(t, answer, host.submissionV2(t, issued)), answer.ClaimID, "build host", "issued", issued)
	if receipt.Platform != "linux" || receipt.DeviceIdentityCustody != linuxCustody || receipt.HomebrewPrefix != "/home/linuxbrew/.linuxbrew" {
		t.Fatalf("receipt = %#v", receipt)
	}

	stored := func(deviceID string) (platform, prefix, custody, class string, readiness int) {
		t.Helper()
		if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT platform,homebrew_prefix,device_identity_custody,device_identity_custody_class,
			(SELECT count(*) FROM managed_script_readiness WHERE device_id=managed_endpoints.id) FROM managed_endpoints WHERE id=$1`, deviceID).Scan(
			&platform, &prefix, &custody, &class, &readiness); err != nil {
			t.Fatal(err)
		}
		return platform, prefix, custody, class, readiness
	}
	if platform, prefix, custody, class, readiness := stored(receipt.DeviceID); platform != "linux" || prefix != "/home/linuxbrew/.linuxbrew" ||
		custody != linuxCustody || class != "software-unattested" || readiness != 0 {
		t.Fatalf("stored endpoint = %q %q %q %q, %d readiness rows", platform, prefix, custody, class, readiness)
	}

	// A Mac still gets its readiness row from the same server.
	mac := newClaimingMac(t, router, mintReusable(t.Context(), t, fixture, 1, 2, time.Hour)[0].Capability)
	macAnswer := mac.claimV3(t, "Studio Mac", http.StatusCreated)
	if status := mac.prove(t, macAnswer); status != http.StatusNoContent {
		t.Fatalf("Mac proof = %d, want 204", status)
	}
	macIssued := mac.challengeV2(t, macAnswer, proposalV2MacOS)
	macReceipt := wantReceiptV2(t, mac.complete(t, macAnswer, mac.submissionV2(t, macIssued)), macAnswer.ClaimID, "Studio Mac", "issued", macIssued)
	if platform, _, _, _, readiness := stored(macReceipt.DeviceID); platform != "macos" || readiness != 1 {
		t.Fatalf("stored Mac = %q, %d readiness rows, want 1", platform, readiness)
	}
	if count, _, _, _ := keyAnomalies(t, fixture); count != 0 {
		t.Fatalf("%d key anomalies after two ordinary enrolments, want none", count)
	}
}

// readyLinuxHost is a proved Linux claim with its signed completion.
type readyLinuxHost struct {
	host       *claimingMac
	name       string
	answer     claimAnswer
	issued     enrollmentcommitment.ChallengeV2
	submission enrollmentcommitment.SubmissionV2
}

func readyLinuxCompletion(t *testing.T, host claimingMac, capability, name string) readyLinuxHost {
	t.Helper()
	host.capability = capability
	answer := host.claimV3As(t, name, "linux", http.StatusCreated)
	if status := host.prove(t, answer); status != http.StatusNoContent {
		t.Fatalf("%s: proof = %d, want 204", name, status)
	}
	issued := host.challengeV2(t, answer, proposalV2Linux)
	return readyLinuxHost{host: &host, name: name, answer: answer, issued: issued, submission: host.submissionV2(t, issued)}
}

func (ready readyLinuxHost) enrol(t *testing.T) enrollmentcommitment.ReceiptV2 {
	t.Helper()
	return wantReceiptV2(t, ready.host.complete(t, ready.answer, ready.submission), ready.answer.ClaimID, ready.name, "issued", ready.issued)
}

// keyAnomalies returns what the audit log says about keys that an active endpoint held.
func keyAnomalies(t *testing.T, fixture *preauthorizedEnrollmentFixture) (count int, subject, key, challenge string) {
	t.Helper()
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT count(*),coalesce(max(subject_id::text),''),
		coalesce(max(data->>'keyId'),''),coalesce(max(data->>'challengeId'),'')
		FROM audit_events WHERE event_type='device.authentication.anomaly' AND data->>'disposition'='refused'
		AND data->>'anomalyClass'='enrolment-key-held-by-active-endpoint'`).Scan(&count, &subject, &key, &challenge); err != nil {
		t.Fatal(err)
	}
	return count, subject, key, challenge
}

// wantCopyRefusalRecorded checks that the refused copy's claim and token use
// ended, that the token's event record says so, and that the audit log names the
// reason, the endpoint and key that the copy holds, and the copy's challenge.
func wantCopyRefusalRecorded(t *testing.T, fixture *preauthorizedEnrollmentFixture, copied readyLinuxHost, holder enrollmentcommitment.ReceiptV2) {
	t.Helper()
	var claim, use string
	var ended bool
	var events, active int
	if err := fixture.harness.ApplicationPool().QueryRow(t.Context(), `SELECT claim.status,token_use.state,token_use.terminal_at IS NOT NULL,
		(SELECT count(*) FROM preauthorized_enrollment_prepare_audit_events WHERE authorization_use_id=token_use.id AND event_type='exhausted'),
		(SELECT count(*) FROM managed_endpoints WHERE status='active')
		FROM device_enrollment_claims AS claim JOIN preauthorized_enrollment_authorization_uses AS token_use ON token_use.claim_id=claim.id
		WHERE claim.id=$1`, copied.answer.ClaimID).Scan(&claim, &use, &ended, &events, &active); err != nil {
		t.Fatal(err)
	}
	if claim != "expired" || use != "exhausted" || !ended || events != 1 || active != 1 {
		t.Fatalf("refused copy: claim %q, use %q (ended %t), %d events, %d active endpoints", claim, use, ended, events, active)
	}
	if count, subject, key, challenge := keyAnomalies(t, fixture); count != 1 || subject != holder.DeviceID || key != holder.KeyID || challenge != copied.issued.ChallengeID {
		t.Fatalf("copied key anomalies = %d for device %q, key %q, challenge %q, want one for %q, %q, %q", count, subject, key, challenge, holder.DeviceID, holder.KeyID, copied.issued.ChallengeID)
	}
}

// Two machines made from one disk image hold one key. Only the first enrols,
// until its endpoint is retired.
func TestLinuxCompletionRefusesTheKeyOfAnActiveEndpoint(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	tokens := mintLinuxTokens(t, fixture, 3)
	host := *newClaimingMac(t, newClaimRouter(t, fixture), tokens[0].Capability)
	enrolled := readyLinuxCompletion(t, host, tokens[0].Capability, "first machine").enrol(t)

	// The same token gives the copy no second claim.
	if response := host.requestClaimV3(t, "copied machine", "linux", linuxCustody); response.Code != http.StatusForbidden {
		t.Fatalf("copy with the same token = %d, want 403", response.Code)
	}
	// The key still belongs to the endpoint after a newer one replaced it.
	spare := newClaimingMac(t, host.router, "")
	sparePublic, err := spare.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		sql  string
		args []any
	}{
		{`UPDATE device_keys SET status='revoked',revoked_at=clock_timestamp() WHERE device_id=$1`, []any{enrolled.DeviceID}},
		{`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES(gen_random_uuid(),$1,2,$2,'active',clock_timestamp())`, []any{enrolled.DeviceID, sparePublic}},
	} {
		if _, err := fixture.harness.MigrationPool().Exec(t.Context(), change.sql, change.args...); err != nil {
			t.Fatal(err)
		}
	}
	copied := readyLinuxCompletion(t, host, tokens[1].Capability, "copied machine")
	if response := copied.host.complete(t, copied.answer, copied.submission); response.Code != http.StatusUnauthorized {
		t.Fatalf("copied machine = %d %s, want 401", response.Code, response.Body)
	}
	wantCopyRefusalRecorded(t, fixture, copied, enrolled)

	// The active endpoint was the only reason: once it is gone, the key enrols.
	if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, enrolled.DeviceID); err != nil {
		t.Fatal(err)
	}
	readyLinuxCompletion(t, host, tokens[2].Capability, "copied machine").enrol(t)
}

// Two copies that complete at the same time cannot both enrol, also when their
// tokens add them to different groups.
func TestLinuxCopiesCompletingTogetherEnrolOneMachine(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	otherGroup := *fixture
	otherGroup.groupID = preauthorizedEnrollmentFixtureGroup(t.Context(), t, fixture)
	host := *newClaimingMac(t, newClaimRouter(t, fixture), "")
	ready := []readyLinuxHost{
		readyLinuxCompletion(t, host, mintLinuxTokens(t, fixture, 1)[0].Capability, "copy one"),
		readyLinuxCompletion(t, host, mintLinuxTokens(t, &otherGroup, 1)[0].Capability, "copy two"),
	}
	answers := make([]*httptest.ResponseRecorder, len(ready))
	start := make(chan struct{})
	var group sync.WaitGroup
	for index := range ready {
		group.Go(func() {
			<-start
			answers[index] = ready[index].host.complete(t, ready[index].answer, ready[index].submission)
		})
	}
	close(start)
	group.Wait()
	refused := 0
	if answers[0].Code == http.StatusOK {
		refused = 1
	}
	if answers[refused].Code != http.StatusUnauthorized || answers[1-refused].Code != http.StatusOK {
		t.Fatalf("completions = %d and %d, want one 200 and one 401", answers[0].Code, answers[1].Code)
	}
	winner := ready[1-refused]
	receipt := wantReceiptV2(t, answers[1-refused], winner.answer.ClaimID, winner.name, "issued", winner.issued)
	wantCopyRefusalRecorded(t, fixture, ready[refused], receipt)
}

// A completion looks for the key only once it holds the account's endpoint lock.
// The race above cannot show this: every completion that adds a device to a group
// already waits for the group writers' lease. So hold the account lock here, and
// let the first machine become active while its copy waits.
func TestLinuxCopyWaitsForTheAccountLockBeforeItsKeyIsChecked(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	otherGroup := *fixture
	otherGroup.groupID = preauthorizedEnrollmentFixtureGroup(t.Context(), t, fixture)
	host := *newClaimingMac(t, newClaimRouter(t, fixture), "")
	first := readyLinuxCompletion(t, host, mintLinuxTokens(t, fixture, 1)[0].Capability, "first machine").enrol(t)
	if _, err := fixture.harness.MigrationPool().Exec(t.Context(), `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, first.DeviceID); err != nil {
		t.Fatal(err)
	}
	copied := readyLinuxCompletion(t, host, mintLinuxTokens(t, &otherGroup, 1)[0].Capability, "copied machine")

	holder, err := fixture.harness.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	var holderPID int32
	if err := holder.QueryRow(t.Context(), `SELECT pg_backend_pid() FROM pg_advisory_xact_lock(hashtextextended('account-endpoints', 0))`).Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	completed := make(chan int, 1)
	go func() { completed <- copied.host.complete(t, copied.answer, copied.submission).Code }()
	deadline := time.After(30 * time.Second)
	for waiting := false; !waiting; {
		if err := fixture.harness.AdminPool().QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, holderPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		select {
		case code := <-completed:
			t.Fatalf("copied machine = %d without waiting for the account lock", code)
		case <-deadline:
			t.Fatal("the copied machine did not reach the account lock")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if _, err := holder.Exec(t.Context(), `UPDATE managed_endpoints SET status='active',revoked_at=NULL WHERE id=$1`, first.DeviceID); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code := <-completed; code != http.StatusUnauthorized {
		t.Fatalf("copied machine = %d, want 401", code)
	}
	wantCopyRefusalRecorded(t, fixture, copied, first)
}
