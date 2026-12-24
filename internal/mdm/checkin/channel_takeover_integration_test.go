package checkin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	mdmenrol "github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/mdm"
)

type takeoverChannelState struct {
	enabledEnrolments  int
	associations       []string
	victimBoundChannel string
	victimRevoked      bool
	attackerBound      string
}

func readTakeoverChannelState(t *testing.T, harness *testdb.Harness, channel string, victim, attacker []byte) takeoverChannelState {
	t.Helper()
	ctx := context.Background()
	pool := harness.MigrationPool()
	var state takeoverChannelState
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled`, channel).Scan(&state.enabledEnrolments); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, `SELECT encode(certificate_sha256,'hex') FROM mdm_certificate_auth_associations WHERE device_channel_id=$1 ORDER BY 1`, channel)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var digest string
		if err := rows.Scan(&digest); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		state.associations = append(state.associations, digest)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT COALESCE(device_channel_id,''), revoked_at IS NOT NULL FROM mdm_scep_identities WHERE certificate_sha256=$1`, victim).Scan(&state.victimBoundChannel, &state.victimRevoked); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT COALESCE(device_channel_id,'') FROM mdm_scep_identities WHERE certificate_sha256=$1`, attacker).Scan(&state.attackerBound); err != nil {
		t.Fatal(err)
	}
	return state
}

func rebindRefusalAudits(t *testing.T, harness *testdb.Harness, certificate []byte) int {
	t.Helper()
	var count int
	if err := harness.MigrationPool().QueryRow(context.Background(), `
		SELECT count(*) FROM audit_events audit
		JOIN mdm_enrolments enrolment ON enrolment.id=audit.subject_id
		WHERE audit.event_type='mdm.enrolment.rebind-refused' AND audit.actor_user_id IS NULL
		  AND audit.data=jsonb_build_object('schemaVersion',1,'reason','foreign-lineage-held-channel','certificateSha256',$1::text,'subjectKind','enrolment')
		  AND enrolment.user_channel_id IS NULL`, hex.EncodeToString(certificate)).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// BMC-0323: on the non-ADE path a profile challenge is an Owner-issued bearer
// that names no device. An identity issued through a second, unrelated
// reservation must not Authenticate onto an existing active channel merely by
// asserting that channel's UDID and serial.
func TestFreshIdentityFromAnotherReservationCannotTakeOverActiveChannel(t *testing.T) {
	t.Parallel()
	harness := rightsLifecycleDatabase(t)
	ctx := context.Background()
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	victimChannel := mdm.Enrollment{UDID: "takeover-victim-udid"}

	victim := testIssuedCertificate(0xc1)
	consumeIssuedIdentity(t, harness, victim, 8191, 0xc1)
	if err := service.AuthenticateWithCertificate(ctx, victim, &mdm.Authenticate{Enrollment: victimChannel, SerialNumber: "VICTIMSERIAL"}); err != nil {
		t.Fatal(err)
	}
	tokenUpdateRightsChannel(t, service, victim, victimChannel)
	victimDigest := sha256.Sum256(victim.Raw)

	attacker := testIssuedCertificate(0xc2)
	consumeIssuedIdentity(t, harness, attacker, 8191, 0xc2)
	attackerDigest := sha256.Sum256(attacker.Raw)

	before := readTakeoverChannelState(t, harness, victimChannel.UDID, victimDigest[:], attackerDigest[:])
	if before.enabledEnrolments != 1 || len(before.associations) != 1 || before.victimBoundChannel != victimChannel.UDID || before.victimRevoked {
		t.Fatalf("victim not active before attack: %+v", before)
	}

	for attempt := 0; attempt < 2; attempt++ {
		err := service.AuthenticateWithCertificate(ctx, attacker, &mdm.Authenticate{Enrollment: victimChannel, SerialNumber: "VICTIMSERIAL"})
		if !errors.Is(err, ErrChannelRebindRefused) || !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("attempt %d: foreign-reservation identity Authenticate onto active channel error=%v, want ErrChannelRebindRefused", attempt, err)
		}
	}
	after := readTakeoverChannelState(t, harness, victimChannel.UDID, victimDigest[:], attackerDigest[:])
	if after.enabledEnrolments != 1 || len(after.associations) != 1 || after.associations[0] != before.associations[0] || after.victimRevoked || after.attackerBound != "" || identityRevoked(t, harness, attackerDigest[:]) {
		t.Fatalf("refused takeover still changed the channel: before=%+v after=%+v", before, after)
	}
	if got := rebindRefusalAudits(t, harness, attackerDigest[:]); got != 1 {
		t.Fatalf("rebind refusal audits=%d, want exactly one across repeated attempts", got)
	}
	if err := service.TokenUpdateWithCertificate(ctx, attacker, rightsToken(t, victimChannel)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("refused identity TokenUpdate error=%v, want unauthenticated", err)
	}
	if err := service.TokenUpdateWithCertificate(ctx, victim, rightsToken(t, victimChannel)); err != nil {
		t.Fatalf("victim identity lost its channel after a refused takeover: %v", err)
	}
}

// A device that removed its profile sends CheckOut; the reinstalled profile's
// fresh identity from a new reservation must then Authenticate normally. An
// identity refused while the channel was held is not spent (#2884): it enrols
// once CheckOut ends the hold.
func TestReenrolmentAfterCheckOutAcceptsNewLineage(t *testing.T) {
	t.Parallel()
	harness := signerHarness(t)
	ctx := context.Background()
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "checkout-reenrol-udid"}
	first := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, first, 8191)
	authenticateRightsIdentity(t, service, first, channel)
	tokenUpdateRightsChannel(t, service, first, channel)

	second := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, second, 8191)
	if err := service.AuthenticateWithCertificate(ctx, second, &mdm.Authenticate{Enrollment: channel}); !errors.Is(err, ErrChannelRebindRefused) {
		t.Fatalf("new lineage before CheckOut error=%v, want refusal", err)
	}
	secondDigest := sha256.Sum256(second.Raw)
	firstDigest := sha256.Sum256(first.Raw)
	if identityRevoked(t, harness, secondDigest[:]) || identityRevoked(t, harness, firstDigest[:]) {
		t.Fatal("refusal must revoke no identity")
	}
	if err := service.CheckOutWithCertificate(ctx, first, &mdm.CheckOut{Enrollment: channel}); err != nil {
		t.Fatal(err)
	}
	// The refused identity is not spent: after CheckOut it enrols the channel.
	authenticateRightsIdentity(t, service, second, channel)
	tokenUpdateRightsChannel(t, service, second, channel)
	if got := rebindRefusalAudits(t, harness, secondDigest[:]); got != 1 {
		t.Fatalf("pre-CheckOut refusal audits=%d, want 1", got)
	}
}

// SCEP renewal appends a certificate to the same issuance lineage; the
// renewed identity may Authenticate onto the enabled channel.
func TestRenewedIdentityOnSameLineageAuthenticatesEnabledChannel(t *testing.T) {
	t.Parallel()
	harness := signerHarness(t)
	ctx := context.Background()
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "renewal-lineage-udid"}
	current := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, current, 8191)
	authenticateRightsIdentity(t, service, current, channel)
	tokenUpdateRightsChannel(t, service, current, channel)

	renewed := localCheckinCertificate(t)
	if err := mdmenrol.NewPostgresIdentityStore(harness.ApplicationPool()).RecordRenewedCertificate(ctx, current, renewed); err != nil {
		t.Fatal(err)
	}
	if err := service.AuthenticateWithCertificate(ctx, renewed, &mdm.Authenticate{Enrollment: channel}); err != nil {
		t.Fatalf("same-lineage renewed identity Authenticate error=%v", err)
	}
	tokenUpdateRightsChannel(t, service, renewed, channel)
	renewedDigest := sha256.Sum256(renewed.Raw)
	if got := rebindRefusalAudits(t, harness, renewedDigest[:]); got != 0 {
		t.Fatalf("renewal recorded %d rebind refusals", got)
	}
}

// Authenticate disables the channel until TokenUpdate. That window must not
// release the channel: only CheckOut, an Owner release or retirement does.
func TestHeldChannelRefusesForeignLineageBetweenAuthenticateAndTokenUpdate(t *testing.T) {
	t.Parallel()
	harness := signerHarness(t)
	ctx := context.Background()
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "pre-token-window-udid"}
	current := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, current, 8191)
	authenticateRightsIdentity(t, service, current, channel)
	tokenUpdateRightsChannel(t, service, current, channel)

	renewed := localCheckinCertificate(t)
	if err := mdmenrol.NewPostgresIdentityStore(harness.ApplicationPool()).RecordRenewedCertificate(ctx, current, renewed); err != nil {
		t.Fatal(err)
	}
	authenticateRightsIdentity(t, service, renewed, channel)
	var enabled bool
	if err := harness.MigrationPool().QueryRow(ctx, `SELECT enabled FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL`, channel.UDID).Scan(&enabled); err != nil || enabled {
		t.Fatalf("Authenticate left enabled=%t err=%v, want the pre-TokenUpdate window", enabled, err)
	}
	foreign := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, foreign, 8191)
	if err := service.AuthenticateWithCertificate(ctx, foreign, &mdm.Authenticate{Enrollment: channel}); !errors.Is(err, ErrChannelRebindRefused) {
		t.Fatalf("foreign lineage in the pre-TokenUpdate window error=%v, want refusal", err)
	}
	tokenUpdateRightsChannel(t, service, renewed, channel)
}

// An enabled channel whose only identity has expired is not live; a new
// profile may enrol it without an Owner release.
func TestExpiredChannelIdentityDoesNotHoldChannel(t *testing.T) {
	t.Parallel()
	harness := signerHarness(t)
	ctx := context.Background()
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "expired-holder-udid"}
	first := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, first, 8191)
	authenticateRightsIdentity(t, service, first, channel)
	tokenUpdateRightsChannel(t, service, first, channel)
	firstDigest := sha256.Sum256(first.Raw)
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET expires_at=clock_timestamp()-interval '1 minute' WHERE certificate_sha256=$1`, firstDigest[:]); err != nil {
		t.Fatal(err)
	}
	second := &x509.Certificate{Raw: []byte("expired-holder successor"), NotAfter: time.Now().Add(time.Hour)}
	seedIssuedProfileIdentity(t, harness, second, 8191)
	authenticateRightsIdentity(t, service, second, channel)
}

func identityRevoked(t *testing.T, harness *testdb.Harness, certificate []byte) bool {
	t.Helper()
	var revoked bool
	if err := harness.MigrationPool().QueryRow(context.Background(), `SELECT revoked_at IS NOT NULL FROM mdm_scep_identities WHERE certificate_sha256=$1`, certificate).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	return revoked
}

// releaseChannelForReenrolment applies exactly the channel effect of the Owner
// release (enrolmentlife.Service.Release, proven end to end in that package):
// every enrolment on the channel that is not checked out is checked out, so a re-enrolment from
// another lineage may Authenticate.
func releaseChannelForReenrolment(t *testing.T, harness *testdb.Harness, channel string) {
	t.Helper()
	if _, err := harness.MigrationPool().Exec(context.Background(), `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=clock_timestamp() WHERE device_channel_id=$1 AND NOT checked_out`, channel); err != nil {
		t.Fatal(err)
	}
}

// The production constructor (NewADEPostgresService, cmd/brewmdmd/mdm_runtime.go)
// over real signed HTTP: a non-ADE identity from another reservation is refused
// and audited, is not revoked, and the held channel is untouched.
func TestADEServiceRefusesAndAuditsNonADEChannelRebind(t *testing.T) {
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "ade-service-rebind-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "victim"), 200)
	before := lifecycleSnapshot(t, h, channel)

	attacker, attackerCert := issuedSignerTransport(t, h, graph.server)
	logs := &policyLog{}
	oldLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { slog.SetDefault(oldLogger) })
	requireSignedStatus(ctx, t, attacker, raceAuthenticate(channel), 400)
	policy := logs.text()
	if !strings.Contains(policy, `"reason":"foreign-lineage-held-channel"`) {
		t.Fatalf("refused Authenticate lacks closed policy reason: %s", policy)
	}
	for _, forbidden := range []string{channel, hex.EncodeToString(attackerCert.Raw), "certificate", "identity", "error", "SerialNumber", "UDID"} {
		if strings.Contains(policy, forbidden) {
			t.Fatalf("refusal policy exposed forbidden field or value %q", forbidden)
		}
	}
	if !bytes.Equal(before, lifecycleSnapshot(t, h, channel)) {
		t.Fatal("refused rebind changed the held channel")
	}
	attackerDigest := sha256.Sum256(attackerCert.Raw)
	victimDigest := sha256.Sum256(graph.f.cert.Raw)
	if got := rebindRefusalAudits(t, h, attackerDigest[:]); got != 1 {
		t.Fatalf("production-path rebind refusal audits=%d, want 1", got)
	}
	if identityRevoked(t, h, attackerDigest[:]) || identityRevoked(t, h, victimDigest[:]) {
		t.Fatal("production path refusal must revoke no identity")
	}
	requireSignedStatus(ctx, t, attacker, raceToken(t, channel, "attacker"), 400)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "victim-again"), 200)
}

// rebindRefusalAuditsFor counts refusal audits for certificate whose subject is
// exactly subject and whose subjectKind matches what that subject names: an
// enrolment row's id is 'enrolment', anything else 'device-channel'.
func rebindRefusalAuditsFor(t *testing.T, harness *testdb.Harness, subject uuid.UUID, certificate []byte) int {
	t.Helper()
	var count int
	if err := harness.MigrationPool().QueryRow(context.Background(), `
		SELECT count(*) FROM audit_events
		WHERE event_type='mdm.enrolment.rebind-refused' AND actor_user_id IS NULL AND subject_id=$1
		  AND data=jsonb_build_object('schemaVersion',1,'reason','foreign-lineage-held-channel','certificateSha256',$2::text,
		      'subjectKind',CASE WHEN EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=$1) THEN 'enrolment' ELSE 'device-channel' END)`, subject, hex.EncodeToString(certificate)).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// BMC-0324: before a new non-ADE device's first TokenUpdate there is no
// enrolment row. Its fresh live association still holds the channel, so a
// foreign identity asserting the UDID in that window is refused and audited
// against the device-channel subject without being revoked, and the victim
// completes its first TokenUpdate.
func TestADEServiceRefusesForeignLineageBeforeFirstTokenUpdate(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	_, readRefusals := channelHoldReaders(t, h)
	channel := "first-enrolment-window-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	var enrolments int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolments WHERE device_channel_id=$1`, channel).Scan(&enrolments); err != nil || enrolments != 0 {
		t.Fatalf("first Authenticate left enrolments=%d err=%v, want the pre-TokenUpdate window", enrolments, err)
	}
	before := lifecycleSnapshot(t, h, channel)

	attacker, attackerCert := issuedSignerTransport(t, h, graph.server)
	for attempt := 0; attempt < 2; attempt++ {
		requireSignedStatus(ctx, t, attacker, raceAuthenticate(channel), 400)
	}
	if !bytes.Equal(before, lifecycleSnapshot(t, h, channel)) {
		t.Fatal("refused first-enrolment takeover changed the channel")
	}
	attackerDigest := sha256.Sum256(attackerCert.Raw)
	victimDigest := sha256.Sum256(graph.f.cert.Raw)
	if got := rebindRefusalAuditsFor(t, h, mdmDeviceChannelSubject(channel), attackerDigest[:]); got != 1 {
		t.Fatalf("first-enrolment window refusal audits=%d, want 1 across repeated attempts", got)
	}
	if identityRevoked(t, h, attackerDigest[:]) || identityRevoked(t, h, victimDigest[:]) {
		t.Fatal("first-enrolment window refusal must revoke no identity")
	}
	refusals := readRefusals()
	if len(refusals) != 1 || refusals[0].SubjectKind != "device-channel" || refusals[0].SubjectID != mdmDeviceChannelSubject(channel).String() || refusals[0].EnrolmentID != nil || refusals[0].Reason != "foreign-lineage-held-channel" || refusals[0].ChannelHold == nil || refusals[0].ChannelHold.State != "awaiting-token-update" || refusals[0].ChannelHold.HeldUntil == nil || !refusals[0].ChannelHold.HeldUntil.Equal(identityWindowEnd(t, h, victimDigest[:])) {
		t.Fatalf("pre-first-TokenUpdate refusal must have no invented release target: %+v", refusals)
	}
	requireSignedStatus(ctx, t, attacker, raceToken(t, channel, "attacker"), 400)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "victim"), 200)
	current := readRefusals()
	enrolment := deviceEnrolmentID(t, h, channel).String()
	if len(current) != 1 || current[0].EnrolmentID == nil || *current[0].EnrolmentID != enrolment || current[0].SubjectKind != "device-channel" || current[0].SubjectID != refusals[0].SubjectID || current[0].ChannelHold == nil || current[0].ChannelHold.State != "held" {
		t.Fatalf("channel-subject history lost after first TokenUpdate: %+v", current)
	}
}

// A same-lineage retry (the same identity again, or a SCEP renewal successor)
// in the first-enrolment window still passes.
func TestADEServiceSameLineageRetryPassesBeforeFirstTokenUpdate(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "first-enrolment-retry-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	successor, successorCert := issuedSuccessorTransport(t, h, graph.server, graph.f.cert)
	requireSignedStatus(ctx, t, successor, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, successor, raceToken(t, channel, "successor"), 200)
	successorDigest := sha256.Sum256(successorCert.Raw)
	victimDigest := sha256.Sum256(graph.f.cert.Raw)
	for _, digest := range [][]byte{successorDigest[:], victimDigest[:]} {
		if got := rebindRefusalAuditsFor(t, h, mdmDeviceChannelSubject(channel), digest); got != 0 {
			t.Fatalf("same-lineage retry recorded %d refusals", got)
		}
	}
}

// A device that never sends TokenUpdate does not hold the channel forever:
// once its identity was issued longer ago than the first-enrolment window, a
// freshly issued profile enrols the channel, and retries do not extend it.
func TestADEServiceFirstEnrolmentWindowExpires(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "first-enrolment-expiry-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	victimDigest := sha256.Sum256(graph.f.cert.Raw)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_scep_identities SET issued_at=clock_timestamp()-make_interval(secs => $2) WHERE certificate_sha256=$1`, victimDigest[:], (FirstTokenUpdateWindow + time.Minute).Seconds()); err != nil {
		t.Fatal(err)
	}
	// A retry by the silent device renews its association but not the window.
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	fresh, freshCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, fresh, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, fresh, raceToken(t, channel, "fresh"), 200)
	freshDigest := sha256.Sum256(freshCert.Raw)
	if identityRevoked(t, h, freshDigest[:]) || rebindRefusalAuditsFor(t, h, mdmDeviceChannelSubject(channel), freshDigest[:]) != 0 {
		t.Fatal("re-enrolment after the window was treated as a refusal")
	}
}

// #2884: a genuine device whose first install
// stalled after Authenticate, and whose second, freshly issued profile was
// refused inside the first-enrolment hold, is not left with a spent profile.
// Once the hold ends, that same refused identity Authenticates and completes
// its first TokenUpdate.
func TestADEServiceRefusedIdentityEnrolsOnceFirstEnrolmentHoldEnds(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "first-enrolment-refused-retry-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	second, secondCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, second, raceAuthenticate(channel), 400)
	secondDigest := sha256.Sum256(secondCert.Raw)
	if got := rebindRefusalAuditsFor(t, h, mdmDeviceChannelSubject(channel), secondDigest[:]); got != 1 {
		t.Fatalf("refusal audits=%d, want 1", got)
	}
	if identityRevoked(t, h, secondDigest[:]) {
		t.Fatal("the refused identity was revoked")
	}
	ageIdentityPastFirstTokenUpdateWindow(t, h, graph.f.cert)
	requireSignedStatus(ctx, t, second, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, second, raceToken(t, channel, "second"), 200)
	if got := rebindRefusalAuditsFor(t, h, mdmDeviceChannelSubject(channel), secondDigest[:]); got != 1 {
		t.Fatalf("refusal audits after the hold ended=%d, want the original 1", got)
	}
}

// A key holder signing an Authenticate for another
// held channel is refused, but its own identity bound to its own channel is
// not revoked by that refusal.
func TestADEServiceRefusalDoesNotRevokeIdentityBoundElsewhere(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	victimChannel := "held-victim-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(victimChannel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, victimChannel, "victim"), 200)

	holder, holderCert := issuedSignerTransport(t, h, graph.server)
	holderChannel := "held-elsewhere-" + uuid.NewString()
	requireSignedStatus(ctx, t, holder, raceAuthenticate(holderChannel), 200)
	requireSignedStatus(ctx, t, holder, raceToken(t, holderChannel, "holder"), 200)

	before := lifecycleSnapshot(t, h, victimChannel)
	requireSignedStatus(ctx, t, holder, raceAuthenticate(victimChannel), 400)
	if !bytes.Equal(before, lifecycleSnapshot(t, h, victimChannel)) {
		t.Fatal("refused rebind changed the held channel")
	}
	holderDigest := sha256.Sum256(holderCert.Raw)
	if got := rebindRefusalAudits(t, h, holderDigest[:]); got != 1 {
		t.Fatalf("refusal audits=%d, want 1", got)
	}
	if identityRevoked(t, h, holderDigest[:]) {
		t.Fatal("refusal revoked an identity bound to another channel")
	}
	requireSignedStatus(ctx, t, holder, raceToken(t, holderChannel, "holder-again"), 200)
}

// After CheckOut the channel keeps a checked-out enrolment. The reinstalled
// profile's Authenticate clears checked_out, so the channel is held again
// before that profile's first TokenUpdate and a foreign lineage is refused.
func TestReenrolmentAfterCheckOutHoldsChannelBeforeTokenUpdate(t *testing.T) {
	t.Parallel()
	harness := signerHarness(t)
	ctx := context.Background()
	service := NewPostgresService(harness.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	channel := mdm.Enrollment{UDID: "checkout-window-udid"}
	first := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, first, 8191)
	authenticateRightsIdentity(t, service, first, channel)
	tokenUpdateRightsChannel(t, service, first, channel)
	if err := service.CheckOutWithCertificate(ctx, first, &mdm.CheckOut{Enrollment: channel}); err != nil {
		t.Fatal(err)
	}
	reinstalled := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, reinstalled, 8191)
	authenticateRightsIdentity(t, service, reinstalled, channel)
	foreign := localCheckinCertificate(t)
	seedIssuedProfileIdentity(t, harness, foreign, 8191)
	if err := service.AuthenticateWithCertificate(ctx, foreign, &mdm.Authenticate{Enrollment: channel}); !errors.Is(err, ErrChannelRebindRefused) {
		t.Fatalf("foreign lineage before the reinstalled profile's TokenUpdate error=%v, want refusal", err)
	}
	tokenUpdateRightsChannel(t, service, reinstalled, channel)
}

func deviceEnrolmentID(t *testing.T, harness *testdb.Harness, channel string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := harness.MigrationPool().QueryRow(t.Context(), `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL`, channel).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func ageIdentityPastFirstTokenUpdateWindow(t *testing.T, harness *testdb.Harness, certificate *x509.Certificate) {
	t.Helper()
	digest := sha256.Sum256(certificate.Raw)
	if _, err := harness.MigrationPool().Exec(t.Context(), `UPDATE mdm_scep_identities SET issued_at=clock_timestamp()-make_interval(secs => $2) WHERE certificate_sha256=$1`, digest[:], (FirstTokenUpdateWindow + time.Minute).Seconds()); err != nil {
		t.Fatal(err)
	}
}

func signedCheckOut(channel string) *mdm.CheckOut {
	return &mdm.CheckOut{Enrollment: mdm.Enrollment{UDID: channel}, MessageType: mdm.MessageType{MessageType: "CheckOut"}}
}

// BMC-0334: the post-CheckOut hold is bounded, so that a reinstall which never
// sends a TokenUpdate cannot keep the channel. After CheckOut, a reinstalled profile's
// Authenticate holds the channel before its first TokenUpdate, but only for
// FirstTokenUpdateWindow from that identity's SCEP issuance, like first
// enrolment. Inside the window a foreign lineage is refused and audited
// against the held enrolment; a same-lineage retry neither is refused nor
// extends the window; once it passes a fresh profile enrols the channel.
func TestADEServicePostCheckOutHoldLapsesAfterFirstTokenUpdateWindow(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "post-checkout-window-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "first"), 200)
	requireSignedStatus(ctx, t, graph.transport, signedCheckOut(channel), 200)
	enrolment := deviceEnrolmentID(t, h, channel)

	reinstalled, reinstalledCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, reinstalled, raceAuthenticate(channel), 200)

	early, earlyCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, early, raceAuthenticate(channel), 400)
	earlyDigest := sha256.Sum256(earlyCert.Raw)
	if got := rebindRefusalAuditsFor(t, h, enrolment, earlyDigest[:]); got != 1 || identityRevoked(t, h, earlyDigest[:]) {
		t.Fatalf("foreign lineage inside the post-CheckOut window: enrolment-subject audits=%d revoked=%t, want 1 and not revoked", got, identityRevoked(t, h, earlyDigest[:]))
	}

	ageIdentityPastFirstTokenUpdateWindow(t, h, reinstalledCert)
	// A retry by the silent reinstalled device is its own lineage: it passes
	// and does not restart the window, which is measured from issuance.
	requireSignedStatus(ctx, t, reinstalled, raceAuthenticate(channel), 200)
	fresh, freshCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, fresh, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, fresh, raceToken(t, channel, "fresh"), 200)
	freshDigest := sha256.Sum256(freshCert.Raw)
	if identityRevoked(t, h, freshDigest[:]) || rebindRefusalAuditsFor(t, h, enrolment, freshDigest[:]) != 0 {
		t.Fatal("re-enrolment after the post-CheckOut window was treated as a refusal")
	}
	if got := deviceEnrolmentID(t, h, channel); got != enrolment {
		t.Fatalf("re-enrolment replaced the enrolment id %s with %s", enrolment, got)
	}
}

// The bound applies only to a lineage that has never completed a TokenUpdate
// on the channel. A renewal successor of the enrolled lineage that
// Authenticates and then goes quiet still holds the channel, however old its
// identity, until CheckOut, an Owner release or retirement (BMC-0323).
func TestADEServiceEnrolledLineageHoldIsNotBoundedByWindow(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "enrolled-lineage-hold-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "enrolled"), 200)
	successor, successorCert := issuedSuccessorTransport(t, h, graph.server, graph.f.cert)
	requireSignedStatus(ctx, t, successor, raceAuthenticate(channel), 200)
	ageIdentityPastFirstTokenUpdateWindow(t, h, successorCert)
	ageIdentityPastFirstTokenUpdateWindow(t, h, graph.f.cert)
	before := lifecycleSnapshot(t, h, channel)

	foreign, foreignCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, foreign, raceAuthenticate(channel), 400)
	if !bytes.Equal(before, lifecycleSnapshot(t, h, channel)) {
		t.Fatal("refused rebind changed the held channel")
	}
	foreignDigest := sha256.Sum256(foreignCert.Raw)
	if got := rebindRefusalAuditsFor(t, h, deviceEnrolmentID(t, h, channel), foreignDigest[:]); got != 1 {
		t.Fatalf("enrolled-lineage refusal audits=%d, want 1", got)
	}
	requireSignedStatus(ctx, t, successor, raceToken(t, channel, "successor"), 200)
}

// An Owner release still frees a channel inside the post-CheckOut window.
func TestADEServicePostCheckOutHoldYieldsToOwnerRelease(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "post-checkout-release-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "first"), 200)
	requireSignedStatus(ctx, t, graph.transport, signedCheckOut(channel), 200)
	reinstalled, _ := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, reinstalled, raceAuthenticate(channel), 200)
	releaseChannelForReenrolment(t, h, channel)
	fresh, _ := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, fresh, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, fresh, raceToken(t, channel, "fresh"), 200)
}

// An enrolled device whose APNs token is reported dead
// (MarkMDMEnrolmentPushTokenDead: enabled=false, not checked out) keeps its
// channel against a foreign lineage, however old its identity (BMC-0323). Its
// live issued rights row proves the lineage completed a TokenUpdate.
func TestADEServiceDeadPushTokenEnrolmentStaysHeld(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "dead-push-token-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "victim"), 200)
	ageIdentityPastFirstTokenUpdateWindow(t, h, graph.f.cert)
	var id pgtype.UUID
	var topic, token pgtype.Text
	if err := h.MigrationPool().QueryRow(ctx, `SELECT id, topic, token_hex FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL`, channel).Scan(&id, &topic, &token); err != nil {
		t.Fatal(err)
	}
	if _, err := mdmdb.New(h.ApplicationPool()).MarkMDMEnrolmentPushTokenDead(ctx, mdmdb.MarkMDMEnrolmentPushTokenDeadParams{UpdatedAt: pgtype.Timestamptz{Time: time.Now(), Valid: true}, ID: id, Topic: topic, TokenHex: token}); err != nil {
		t.Fatalf("mark push token dead: %v", err)
	}
	var enabled, checkedOut bool
	if err := h.MigrationPool().QueryRow(ctx, `SELECT enabled, checked_out FROM mdm_enrolments WHERE id=$1`, id).Scan(&enabled, &checkedOut); err != nil || enabled || checkedOut {
		t.Fatalf("after token-dead enabled=%t checked_out=%t err=%v, want disabled and not checked out", enabled, checkedOut, err)
	}
	// The enrolment detail reports the same untimed hold.
	requireChannelHold(t, channelHoldReader(t, h)(uuid.UUID(id.Bytes)), deviceread.ChannelHoldHeld, nil)
	before := lifecycleSnapshot(t, h, channel)
	attacker, attackerCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, attacker, raceAuthenticate(channel), 400)
	if !bytes.Equal(before, lifecycleSnapshot(t, h, channel)) {
		t.Fatal("refused rebind changed the held channel")
	}
	attackerDigest := sha256.Sum256(attackerCert.Raw)
	victimDigest := sha256.Sum256(graph.f.cert.Raw)
	if got := rebindRefusalAuditsFor(t, h, uuid.UUID(id.Bytes), attackerDigest[:]); got != 1 || identityRevoked(t, h, victimDigest[:]) {
		t.Fatalf("dead-token refusal audits=%d victim revoked=%t, want 1 and not revoked", got, identityRevoked(t, h, victimDigest[:]))
	}
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "victim-again"), 200)
}

// rebindRefusalSubject reads the one refusal audit naming certificate: its
// subject, its subjectKind ("" when absent) and whether the subject is an
// mdm_enrolments id.
func rebindRefusalSubject(t *testing.T, harness *testdb.Harness, certificate []byte) (subject uuid.UUID, kind string, enrolmentRow bool) {
	t.Helper()
	var rows int
	if err := harness.MigrationPool().QueryRow(t.Context(), `
		SELECT count(*), COALESCE(min(subject_id::text),'00000000-0000-0000-0000-000000000000')::uuid, COALESCE(min(data->>'subjectKind'),''),
		       COALESCE(bool_and(EXISTS(SELECT 1 FROM mdm_enrolments WHERE id=audit_events.subject_id)),false)
		FROM audit_events
		WHERE event_type='mdm.enrolment.rebind-refused' AND data->>'certificateSha256'=$1`, hex.EncodeToString(certificate)).Scan(&rows, &subject, &kind, &enrolmentRow); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("refusal audits for the refused identity=%d, want 1", rows)
	}
	return subject, kind, enrolmentRow
}

// BMC-0334: a refusal on an enrolled channel names its subject kind
// 'enrolment', and the subject is that enrolment's id (production
// constructor over signed HTTP).
func TestRebindRefusalAuditNamesEnrolmentSubjectKind(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "subject-kind-enrolment-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	requireSignedStatus(ctx, t, graph.transport, raceToken(t, channel, "victim"), 200)
	attacker, attackerCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, attacker, raceAuthenticate(channel), 400)
	digest := sha256.Sum256(attackerCert.Raw)
	subject, kind, enrolmentRow := rebindRefusalSubject(t, h, digest[:])
	if kind != "enrolment" || subject != deviceEnrolmentID(t, h, channel) || !enrolmentRow {
		t.Fatalf("enrolled-channel refusal subjectKind=%q subject=%s enrolmentRow=%t, want enrolment naming the device enrolment", kind, subject, enrolmentRow)
	}
}

// BMC-0334: a refusal before the channel's first TokenUpdate, when it has no
// enrolment, names its subject kind 'device-channel', and the subject is the
// name-based device-channel subject, which is no enrolment's id.
func TestRebindRefusalAuditNamesDeviceChannelSubjectKind(t *testing.T) {
	t.Parallel()
	graph := newOwnedCheckinGraph(t)
	h := graph.f.h
	ctx := t.Context()
	channel := "subject-kind-channel-" + uuid.NewString()
	requireSignedStatus(ctx, t, graph.transport, raceAuthenticate(channel), 200)
	attacker, attackerCert := issuedSignerTransport(t, h, graph.server)
	requireSignedStatus(ctx, t, attacker, raceAuthenticate(channel), 400)
	digest := sha256.Sum256(attackerCert.Raw)
	subject, kind, enrolmentRow := rebindRefusalSubject(t, h, digest[:])
	if kind != "device-channel" || subject != mdmDeviceChannelSubject(channel) || enrolmentRow {
		t.Fatalf("first-enrolment refusal subjectKind=%q subject=%s enrolmentRow=%t, want device-channel naming the channel subject", kind, subject, enrolmentRow)
	}
}
