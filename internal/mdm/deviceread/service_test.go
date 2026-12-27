package deviceread

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func TestCorrelationEvidenceDigestAuthenticatesCanonicalSafeSummary(t *testing.T) {
	evidence, encoded, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if evidence != (CorrelationEvidence{Basis: "complete-current-tuple", Tuple: "complete"}) {
		t.Fatalf("evidence = %#v", evidence)
	}
	if !bytes.Equal(encoded, []byte(`{"basis":"complete-current-tuple","tuple":"complete"}`)) {
		t.Fatalf("encoded evidence = %s", encoded)
	}
	if _, err := decodeCorrelationEvidence(encoded, digest[:]); err != nil {
		t.Fatalf("decodeCorrelationEvidence() error = %v", err)
	}
	digest[0] ^= 0xff
	if _, err := decodeCorrelationEvidence(encoded, digest[:]); err == nil {
		t.Fatal("decodeCorrelationEvidence() accepted a mismatched digest")
	}
}

func TestDuplicateAgentResultsAreConservativelyAmbiguous(t *testing.T) {
	agentID := uuid.New()
	duplicates := duplicateAgentResults([]mdm.AgentDeviceCorrelation{
		{DeviceChannelID: "channel-a", AgentDeviceID: agentID, Status: mdm.CorrelationHigh, Confidence: "high"},
		{DeviceChannelID: "channel-b", AgentDeviceID: agentID, Status: mdm.CorrelationVerified, Confidence: "verified"},
		{DeviceChannelID: "channel-c", AgentDeviceID: uuid.New(), Status: mdm.CorrelationHigh, Confidence: "high"},
	})
	if !duplicates[agentID] || len(duplicates) != 1 {
		t.Fatalf("duplicates = %#v", duplicates)
	}
}

func TestEnrolmentSupportFlagsUseTheMacOS27Floor(t *testing.T) {
	stringPointer := func(value string) *string { return &value }
	for _, test := range []struct {
		name    string
		os      *string
		version *string
		flagged bool
	}{
		{name: "unknown", os: nil, version: nil},
		{name: "other operating system", os: stringPointer("iOS"), version: stringPointer("26.0")},
		{name: "malformed version", os: stringPointer("macOS"), version: stringPointer("unknown")},
		{name: "malformed minor version", os: stringPointer("macOS"), version: stringPointer("26.invalid")},
		{name: "below floor", os: stringPointer("macos"), version: stringPointer("26.6.2"), flagged: true},
		{name: "at floor", os: stringPointer("macOS"), version: stringPointer("27.0")},
		{name: "future major", os: stringPointer("macOS"), version: stringPointer("28.1")},
	} {
		t.Run(test.name, func(t *testing.T) {
			flags := enrolmentSupportFlags(test.os, test.version)
			if test.flagged {
				if len(flags) != 1 || flags[0] != (EnrolmentSupportFlag{Code: "unsupported_os_floor", MinimumOSVersion: "27.0"}) {
					t.Fatalf("flags = %#v", flags)
				}
				return
			}
			if len(flags) != 0 {
				t.Fatalf("flags = %#v, want empty", flags)
			}
		})
	}
}

func TestDeviceScopedDeclarativeEnablerNameForOperator(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDeviceReadHarness(t)
	ownerID, _ := seedDeviceReadSession(ctx, t, harness)
	operatorID, operatorSessionID := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, harness.ApplicationPool(), rolefixture.RoleSpec{UserID: operatorID, Role: "operator"}); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, operatorSessionID, operatorID, bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), operatorSessionID)
	if !authz.Allows(authz.Operator, authz.FleetRead) || authz.Allows(authz.Operator, authz.AccessRead) {
		t.Fatal("operator authority assumptions changed")
	}
	actorID, deviceID, enrolmentID := uuid.New(), uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,display_name,display_name_source,display_name_updated_at,display_name_updated_by_user_id) VALUES($1,'active','Named Enabler','owner-maintained',clock_timestamp(),$2) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM person`, actorID, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Bound endpoint','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, deviceID, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version) VALUES('bound-channel','macOS','27.0')`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,'bound-channel','bound-channel','device','topic','magic','aa',true,1,true)`, enrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,$2)`, enrolmentID, actorID.String()); err != nil {
		t.Fatal(err)
	}
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'bound-channel',$2,'high','high',$3::jsonb,$4,clock_timestamp())`, uuid.New(), deviceID, string(evidence), digest[:]); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(harness.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	operator := auth.Session{ID: operatorSessionID.String(), UserID: operatorID.String(), Scope: authz.GeneralSession}
	for _, test := range []struct{ actor, want string }{
		{actorID.String(), "Named Enabler"}, {"legacy arbitrary text", ""}, {uuid.NewString(), ""},
	} {
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_declarative_state SET enabled_by=$2 WHERE enrolment_id=$1`, enrolmentID, test.actor); err != nil {
			t.Fatal(err)
		}
		view, err := service.Device(ctx, operator, deviceID.String())
		if err != nil {
			t.Fatalf("Device(%q): %v", test.actor, err)
		}
		if view.DeviceID != deviceID.String() || len(view.MDM.Declarative.Channels) != 1 {
			t.Fatalf("unbounded or missing device view: %#v", view)
		}
		channel := view.MDM.Declarative.Channels[0]
		if channel.EnabledBy == nil || *channel.EnabledBy != test.actor || (test.want == "" && channel.EnabledByDisplayName != nil) || (test.want != "" && (channel.EnabledByDisplayName == nil || *channel.EnabledByDisplayName != test.want)) {
			t.Fatalf("operator device channel for actor %q: %#v", test.actor, channel)
		}
	}
}

func TestDeviceReturnsCorrelatedMDMWhenCurrentAgentFactsAreAbsent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDeviceReadHarness(t)
	userID, sessionID := seedDeviceReadSession(ctx, t, harness)
	deviceID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'endpoint', 'test', 'active', clock_timestamp(), $2, 'macos', '/opt/homebrew')`, deviceID, userID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, model_identifier, operating_system, os_version) VALUES ('channel', 'Mac15,6', 'macos', '15.6')`); err != nil {
		t.Fatalf("seed MDM device: %v", err)
	}
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) VALUES ($1, 'channel', $2, 'high', 'high', $3::jsonb, $4, clock_timestamp())`, uuid.New(), deviceID, string(evidence), digest[:]); err != nil {
		t.Fatalf("seed correlation: %v", err)
	}
	service, err := NewService(harness.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.Device(ctx, auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}, deviceID.String())
	if err != nil {
		t.Fatalf("Device() error = %v", err)
	}
	if view.Agent != nil || view.MDM.Status != "observed" || view.MDM.Correlation == nil || view.MDM.Correlation.Status != mdm.CorrelationHigh || view.MDM.Declarative.Status != "observed" || len(view.MDM.Declarative.Channels) != 0 || len(view.MDM.SupportFlags) != 1 || view.MDM.SupportFlags[0].Code != "unsupported_os_floor" {
		t.Fatalf("Device() = %#v", view)
	}
}

func TestDeviceProjectsObservedProfileListWithoutAgentFacts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDeviceReadHarness(t)
	userID, sessionID := seedDeviceReadSession(ctx, t, harness)
	deviceID, enrolmentID, commandID := uuid.New(), uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'endpoint', 'test', 'active', clock_timestamp(), $2, 'macos', '/opt/homebrew')`, deviceID, userID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id) VALUES ('channel')`); err != nil {
		t.Fatalf("seed MDM device: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type) VALUES ($1, 'channel', 'channel', 'device')`, enrolmentID); err != nil {
		t.Fatalf("seed enrolment: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands (id, command_uuid, request_type, raw_payload, expires_at) VALUES ($1, 'profile-list', 'ProfileList', $2, clock_timestamp() + interval '1 hour')`, commandID, []byte("payload")); err != nil {
		t.Fatalf("seed command: %v", err)
	}
	profileUUID := "4f4a9a8c-7fbb-4856-8e82-49df9ab56fec"
	for _, fact := range []struct {
		path  string
		value string
	}{
		{"ProfileList/_observedCount", "1"},
		{"ProfileList/ProfileList/0/PayloadIdentifier", `"app.brewmdm.enrollment"`},
		{"ProfileList/ProfileList/0/PayloadUUID", `"` + strings.ToUpper(profileUUID) + `"`},
		{"ProfileList/ProfileList/0/PayloadDisplayName", `"BrewMDM Enrolment"`},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_inventory_facts (enrolment_id, command_id, request_type, path, value, observed_at) VALUES ($1, $2, 'ProfileList', $3, $4::jsonb, clock_timestamp())`, enrolmentID, commandID, fact.path, fact.value); err != nil {
			t.Fatalf("seed ProfileList fact %s: %v", fact.path, err)
		}
	}
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) VALUES ($1, 'channel', $2, 'high', 'high', $3::jsonb, $4, clock_timestamp())`, uuid.New(), deviceID, string(evidence), digest[:]); err != nil {
		t.Fatalf("seed correlation: %v", err)
	}
	service, err := NewService(harness.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: profileUUID}, 10)
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.Device(ctx, auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}, deviceID.String())
	if err != nil {
		t.Fatalf("Device() error = %v", err)
	}
	if view.Agent != nil || view.MDM.Profiles.Status != ProfileCollectionObserved || len(view.MDM.Profiles.Items) != 1 {
		t.Fatalf("Device() = %#v", view)
	}
	profile := view.MDM.Profiles.Items[0]
	if profile.Identifier != "app.brewmdm.enrollment" || profile.UUID != profileUUID || profile.Source != ProfileSourceEnrolment || profile.Managed || profile.Organization != nil {
		t.Fatalf("profile = %#v", profile)
	}
	// A profile BrewMDM did not install may carry the all-zero PayloadUUID.
	// It must not hide the profile list.
	zeroUUID := uuid.Nil.String()
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_inventory_facts SET value = to_jsonb($2::text) WHERE enrolment_id = $1 AND path = 'ProfileList/ProfileList/0/PayloadUUID'`, enrolmentID, zeroUUID); err != nil {
		t.Fatalf("set all-zero PayloadUUID: %v", err)
	}
	view, err = service.Device(ctx, auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}, deviceID.String())
	if err != nil {
		t.Fatalf("Device() with all-zero PayloadUUID error = %v", err)
	}
	if view.MDM.Profiles.Status != ProfileCollectionObserved || len(view.MDM.Profiles.Items) != 1 || view.MDM.Profiles.Items[0].UUID != zeroUUID {
		t.Fatalf("all-zero PayloadUUID profiles = %#v", view.MDM.Profiles)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE mdm_inventory_facts SET value = '2'::jsonb WHERE enrolment_id = $1 AND path = 'ProfileList/_observedCount'`, enrolmentID); err != nil {
		t.Fatalf("truncate ProfileList marker: %v", err)
	}
	view, err = service.Device(ctx, auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}, deviceID.String())
	if err != nil {
		t.Fatalf("Device() with incomplete ProfileList error = %v", err)
	}
	if view.MDM.Correlation == nil || view.MDM.Profiles.Status != ProfileCollectionUnavailable || len(view.MDM.Profiles.Items) != 0 {
		t.Fatalf("incomplete ProfileList Device() = %#v", view)
	}
}

func TestReconcileTreatsIncompleteMDMIdentityAsUncorrelated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDeviceReadHarness(t)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, serial_number) VALUES ('incomplete', 'SERIAL')`); err != nil {
		t.Fatalf("seed incomplete MDM device: %v", err)
	}
	service, err := NewService(harness.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	var status, confidence string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status, confidence FROM mdm_agent_device_correlations WHERE device_channel_id='incomplete'`).Scan(&status, &confidence); err != nil {
		t.Fatalf("read correlation: %v", err)
	}
	if status != mdm.CorrelationUncorrelated || confidence != "none" {
		t.Fatalf("correlation = %s/%s", status, confidence)
	}
}

func TestReadAgentDevicesProjectsOnlyCorrelationTuple(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDeviceReadHarness(t)
	deviceID, observationID := uuid.New(), uuid.New()
	ownerID, _ := seedDeviceReadSession(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'endpoint', 'test', 'active', clock_timestamp(), $2, 'macos', '/opt/homebrew')`, deviceID, ownerID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
		VALUES ($1, $2, clock_timestamp(), clock_timestamp(), $3, '{"hardware":{"serialNumber":"SERIAL","modelIdentifier":"Mac15,6"},"operatingSystem":{"name":"macOS","version":"26.0"}}'::jsonb)`, observationID, deviceID, bytes.Repeat([]byte{0x77}, 32)); err != nil {
		t.Fatalf("seed observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) VALUES ($1, $2, clock_timestamp(), clock_timestamp())`, deviceID, observationID); err != nil {
		t.Fatalf("seed fact head: %v", err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	items, err := readAgentDevices(ctx, tx, 10, nil)
	if err != nil {
		t.Fatalf("readAgentDevices() error = %v", err)
	}
	if len(items) != 1 || items[0].DeviceID != deviceID || items[0].SerialNumber != "SERIAL" || items[0].ModelIdentifier != "Mac15,6" || items[0].OperatingSystem != "macOS" || items[0].OSVersion != "26.0" {
		t.Fatalf("readAgentDevices() = %#v", items)
	}
}

func TestLatestBindGuardsReDerivationAfterDrift(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx := context.Background()
	agentID := uuid.New()
	ownerID, sessionID := seedDeviceReadSession(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'bound-agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agentID, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version) VALUES('bound-channel','macOS','15.7')`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'bound-channel','conflict','none','{}',$2,clock_timestamp())`, uuid.New(), bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_correlation_resolutions(id,device_channel_id,agent_device_id,resolution,created_at,actor_user_id,actor_session_id,idempotency_digest) VALUES($1,'bound-channel',$2,'bind',clock_timestamp(),$3,$4,$5)`, uuid.New(), agentID, ownerID, sessionID, bytes.Repeat([]byte{0x91}, 32)); err != nil {
		t.Fatal(err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	bindings, _, decisions, err := readCorrelationGuards(ctx, tx, 10)
	if err != nil || bindings["bound-channel"] != agentID || decisions["bound-channel"] != agentID {
		t.Fatalf("latest bind guard: bindings=%v decisions=%v err=%v", bindings, decisions, err)
	}
}

func seedDeviceReadSession(ctx context.Context, t *testing.T, harness *testdb.Harness) (uuid.UUID, uuid.UUID) {
	t.Helper()
	userID, err := rolefixture.Create(ctx, harness.ApplicationPool(), rolefixture.RoleSpec{Role: "owner"})
	if err != nil {
		t.Fatalf("seed Owner: %v", err)
	}
	return userID, seedDeviceReadBrowserSession(ctx, t, harness, userID)
}

func seedDeviceReadBrowserSession(ctx context.Context, t *testing.T, harness *testdb.Harness, userID uuid.UUID) uuid.UUID {
	t.Helper()
	sessionID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, userID, bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)); err != nil {
		t.Fatalf("seed browser session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return sessionID
}

func TestRetriableConcurrencyFailureCoversLostRacesOnly(t *testing.T) {
	if !retriableConcurrencyFailure(errRetriableConcurrency) {
		t.Fatal("the sentinel is not retriable")
	}
	for _, code := range []string{"40001", "40P01"} {
		if !retriableConcurrencyFailure(fmt.Errorf("wrapped: %w", &pgconn.PgError{Code: code})) {
			t.Fatalf("SQLSTATE %s is not retriable", code)
		}
	}
	for _, err := range []error{ErrUnavailable, ErrForbidden, &pgconn.PgError{Code: "23503"}, errors.New("other")} {
		if retriableConcurrencyFailure(err) {
			t.Fatalf("%v was treated as a lost race", err)
		}
	}
}

// The stage crash class, driven from a fixture. The correlation write carries a
// foreign key to managed_endpoints, so PostgreSQL runs
// SELECT 1 FROM ONLY managed_endpoints ... FOR KEY SHARE as a referential
// integrity check. FOR KEY SHARE conflicts only with FOR UPDATE, so the
// interleaving that raises SQLSTATE 40001 is narrower than it looks and every
// earlier attempt at this regression came back green by missing it:
//
//   - A parent update that COMMITS BEFORE the child insert does nothing. The
//     insert proceeds and no error is raised.
//   - A concurrent non-key update does nothing either. FOR KEY SHARE and the
//     FOR NO KEY UPDATE a plain UPDATE takes do not conflict, so nothing blocks.
//   - Repeatable read takes its snapshot at the FIRST STATEMENT, not at BEGIN,
//     so a transaction whose first statement is the insert has nothing to
//     conflict with.
//
// What does raise it is below: the competitor holds SELECT ... FOR UPDATE on the
// endpoint row, the correlation insert blocks inside the foreign-key check, and
// the competitor then commits an update to that row. Live this is an agent poll,
// which locks the endpoint with FOR UPDATE and then records liveness against it
// (internal/command/delivery.go:64 and internal/deviceliveness/activity.go:31),
// running against the maintenance correlation pass. One enrolled Mac was enough
// to raise it nine times in seventy minutes.
func TestCorrelationWriteRaisesSerializationFailureAgainstAConcurrentEndpointUpdate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDeviceReadHarness(t)
	ownerID, _ := seedDeviceReadSession(ctx, t, harness)
	endpointID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'endpoint', 'test', 'active', clock_timestamp(), $2, 'macos', '/opt/homebrew')`, endpointID, ownerID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, serial_number) VALUES ('channel', 'SERIAL')`); err != nil {
		t.Fatalf("seed MDM device: %v", err)
	}

	// The agent poll. Rolled back rather than left open on any early exit: an
	// uncommitted blocker stranded by t.Fatal holds the connection the blocked
	// insert is waiting on, and the pool teardown then waits for both.
	poll, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = poll.Rollback(ctx) }()
	var locked uuid.UUID
	if err := poll.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id = $1 FOR UPDATE`, endpointID).Scan(&locked); err != nil {
		t.Fatalf("agent poll endpoint lock: %v", err)
	}

	// The maintenance correlation pass, on the isolation level Reconcile uses.
	pass, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pass.Rollback(ctx) }()
	var seeded int
	if err := pass.QueryRow(ctx, `SELECT count(*) FROM managed_endpoints WHERE id = $1`, endpointID).Scan(&seeded); err != nil {
		t.Fatalf("fix the pass snapshot: %v", err)
	}
	if seeded != 1 {
		t.Fatalf("seeded endpoints = %d", seeded)
	}

	correlationWrite := make(chan error, 1)
	go func() {
		_, err := pass.Exec(ctx, `
			INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at)
			VALUES ($1, 'channel', $2, 'high', 'high', '{"basis":"complete-current-tuple","tuple":"complete"}'::jsonb, $3, clock_timestamp())`,
			uuid.New(), endpointID, bytes.Repeat([]byte{0x5a}, 32))
		correlationWrite <- err
	}()

	waitForBlockedBackend(ctx, t, harness)

	if _, err := poll.Exec(ctx, `UPDATE managed_endpoints SET last_seen_at = clock_timestamp() WHERE id = $1`, endpointID); err != nil {
		t.Fatalf("agent poll liveness update: %v", err)
	}
	if err := poll.Commit(ctx); err != nil {
		t.Fatalf("agent poll commit: %v", err)
	}

	err = <-correlationWrite
	if err == nil {
		t.Fatal("the correlation write did not lose the race")
	}
	var postgresError *pgconn.PgError
	if !errors.As(err, &postgresError) || postgresError.Code != "40001" {
		t.Fatalf("correlation write error = %v", err)
	}
	if !retriableConcurrencyFailure(err) {
		t.Fatal("the observed stage failure is not classified as retriable")
	}
}

// Wait for the correlation insert to be blocked inside its foreign-key check
// rather than sleeping for a guessed interval. Releasing the competitor before
// the insert has queued behind it produces a green test that proves nothing.
func waitForBlockedBackend(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var blocked int
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query ILIKE '%mdm_agent_device_correlations%'`).Scan(&blocked); err != nil {
			t.Fatalf("read blocked backends: %v", err)
		}
		if blocked > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the correlation write never blocked on the endpoint lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The half that fails without the retry landed in def68b7. Before it, Reconcile
// mapped the lost race to ErrUnavailable and returned it, the maintenance runner
// treated that as fatal, and stage exited: the crash observed at
// 2026-09-06T18:30:24Z. Here the same interleaving is driven through the service.
func TestReconcileSurvivesLosingTheRaceWithAnAgentPoll(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDeviceReadHarness(t)
	ownerID, _ := seedDeviceReadSession(ctx, t, harness)
	endpointID, observationID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'endpoint', 'test', 'active', clock_timestamp(), $2, 'macos', '/opt/homebrew')`, endpointID, ownerID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
		VALUES ($1, $2, clock_timestamp(), clock_timestamp(), $3, '{"hardware":{"serialNumber":"SERIAL","modelIdentifier":"Mac15,6"},"operatingSystem":{"name":"macOS","version":"26.0"}}'::jsonb)`, observationID, endpointID, bytes.Repeat([]byte{0x77}, 32)); err != nil {
		t.Fatalf("seed observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) VALUES ($1, $2, clock_timestamp(), clock_timestamp())`, endpointID, observationID); err != nil {
		t.Fatalf("seed fact head: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, serial_number, model_identifier, operating_system, os_version) VALUES ('channel', 'SERIAL', 'Mac15,6', 'macOS', '26.0')`); err != nil {
		t.Fatalf("seed MDM device: %v", err)
	}

	poll, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = poll.Rollback(ctx) }()
	var locked uuid.UUID
	if err := poll.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id = $1 FOR UPDATE`, endpointID).Scan(&locked); err != nil {
		t.Fatalf("agent poll endpoint lock: %v", err)
	}

	service, err := NewService(harness.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	reconciled := make(chan error, 1)
	go func() { reconciled <- service.Reconcile(ctx) }()

	waitForBlockedBackend(ctx, t, harness)

	if _, err := poll.Exec(ctx, `UPDATE managed_endpoints SET last_seen_at = clock_timestamp() WHERE id = $1`, endpointID); err != nil {
		t.Fatalf("agent poll liveness update: %v", err)
	}
	if err := poll.Commit(ctx); err != nil {
		t.Fatalf("agent poll commit: %v", err)
	}

	if err := <-reconciled; err != nil {
		t.Fatalf("Reconcile() lost the race and gave up: %v", err)
	}
	var status, confidence string
	var agentDeviceID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status, confidence, agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id='channel'`).Scan(&status, &confidence, &agentDeviceID); err != nil {
		t.Fatalf("read correlation: %v", err)
	}
	if status != mdm.CorrelationHigh || confidence != "high" || agentDeviceID != endpointID {
		t.Fatalf("correlation = %s/%s/%s", status, confidence, agentDeviceID)
	}
}

// An unchanged correlation must not rewrite its foreign key while an agent
// poll holds the endpoint FOR UPDATE. The pass should finish under the lock,
// then the competitor can commit its liveness update. This is the steady-state
// control for the real first/new mapping race above.
func TestReconcileDoesNotBlockUnchangedCorrelationBehindEndpointUpdate(t *testing.T) {
	// Not parallel: Reconcile has two seconds to finish, which tests sharing
	// the runner could use up without any lock being held.
	harness := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ownerID, _ := seedDeviceReadSession(ctx, t, harness)
	endpointID, observationID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'endpoint', 'test', 'active', clock_timestamp(), $2, 'macos', '/opt/homebrew')`, endpointID, ownerID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
		VALUES ($1, $2, clock_timestamp(), clock_timestamp(), $3, '{"hardware":{"serialNumber":"SERIAL","modelIdentifier":"Mac15,6"},"operatingSystem":{"name":"macOS","version":"26.0"}}'::jsonb)`, observationID, endpointID, bytes.Repeat([]byte{0x77}, 32)); err != nil {
		t.Fatalf("seed observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) VALUES ($1, $2, clock_timestamp(), clock_timestamp())`, endpointID, observationID); err != nil {
		t.Fatalf("seed fact head: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, serial_number, model_identifier, operating_system, os_version) VALUES ('channel', 'SERIAL', 'Mac15,6', 'macOS', '26.0')`); err != nil {
		t.Fatalf("seed MDM device: %v", err)
	}
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) VALUES ($1, 'channel', $2, 'high', 'high', $3::jsonb, $4, clock_timestamp())`, uuid.New(), endpointID, string(evidence), digest[:]); err != nil {
		t.Fatalf("seed existing correlation: %v", err)
	}
	var previous time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT evaluated_at FROM mdm_agent_device_correlations WHERE device_channel_id='channel'`).Scan(&previous); err != nil {
		t.Fatal(err)
	}

	poll, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			_ = poll.Rollback(context.Background())
		}
	}()
	var locked uuid.UUID
	if err := poll.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id = $1 FOR UPDATE`, endpointID).Scan(&locked); err != nil {
		t.Fatalf("agent poll endpoint lock: %v", err)
	}

	service, err := NewService(harness.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	reconciled := make(chan error, 1)
	assertCtx, assertCancel := context.WithTimeout(ctx, 2*time.Second)
	defer assertCancel()
	go func() { reconciled <- service.Reconcile(assertCtx) }()
	select {
	case err := <-reconciled:
		if err != nil {
			_ = poll.Rollback(context.Background())
			released = true
			t.Fatalf("unchanged Reconcile() error = %v", err)
		}
	case <-assertCtx.Done():
		_ = poll.Rollback(context.Background())
		released = true
		if err := <-reconciled; err == nil {
			t.Fatal("unchanged Reconcile() did not finish while endpoint lock was held")
		}
		t.Fatal("unchanged Reconcile() blocked on the endpoint lock")
	}
	var evaluated time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT evaluated_at FROM mdm_agent_device_correlations WHERE device_channel_id='channel' AND status='high' AND agent_device_id=$1`, endpointID).Scan(&evaluated); err != nil || !evaluated.After(previous) {
		t.Fatalf("equivalent evaluation clock did not advance: %v -> %v: %v", previous, evaluated, err)
	}

	var blocked int
	if err := harness.ApplicationPool().QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query ILIKE '%mdm_agent_device_correlations%'`).Scan(&blocked); err != nil {
		t.Fatalf("read blocked backends: %v", err)
	}
	if blocked != 0 {
		t.Fatalf("unchanged correlation left %d blocked backend(s)", blocked)
	}
	if _, err := poll.Exec(context.Background(), `UPDATE managed_endpoints SET last_seen_at = clock_timestamp() WHERE id = $1`, endpointID); err != nil {
		t.Fatalf("agent poll liveness update: %v", err)
	}
	if err := poll.Commit(context.Background()); err != nil {
		t.Fatalf("agent poll commit: %v", err)
	}
	released = true
}

// A changed mapping must still use the foreign-key path. The old endpoint is
// cleared, the new endpoint is written, and the real endpoint-poll race is
// allowed to raise 40001 before Reconcile retries on a fresh snapshot.
func TestReconcileChangesCorrelationThroughEndpointUpdateRace(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ownerID, _ := seedDeviceReadSession(ctx, t, harness)
	endpointA, endpointB := uuid.New(), uuid.New()
	observationA, observationB := uuid.New(), uuid.New()
	for _, endpoint := range []struct {
		id            uuid.UUID
		serial        string
		observationID uuid.UUID
	}{
		{endpointA, "SERIAL-A", observationA},
		{endpointB, "SERIAL-B", observationB},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, $2, 'test', 'active', clock_timestamp(), $3, 'macos', '/opt/homebrew')`, endpoint.id, endpoint.id.String(), ownerID); err != nil {
			t.Fatalf("seed endpoint %s: %v", endpoint.id, err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `
			INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
			VALUES ($1, $2, clock_timestamp(), clock_timestamp(), $3, jsonb_build_object('hardware', jsonb_build_object('serialNumber', $4::text, 'modelIdentifier', 'Mac15,6'), 'operatingSystem', jsonb_build_object('name', 'macOS', 'version', '26.0')))`, endpoint.observationID, endpoint.id, bytes.Repeat([]byte{0x77}, 32), endpoint.serial); err != nil {
			t.Fatalf("seed observation %s: %v", endpoint.id, err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) VALUES ($1, $2, clock_timestamp(), clock_timestamp())`, endpoint.id, endpoint.observationID); err != nil {
			t.Fatalf("seed fact head %s: %v", endpoint.id, err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, serial_number, model_identifier, operating_system, os_version) VALUES ('channel', 'SERIAL-B', 'Mac15,6', 'macOS', '26.0')`); err != nil {
		t.Fatalf("seed MDM device: %v", err)
	}
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) VALUES ($1, 'channel', $2, 'high', 'high', $3::jsonb, $4, clock_timestamp())`, uuid.New(), endpointA, string(evidence), digest[:]); err != nil {
		t.Fatalf("seed old correlation: %v", err)
	}

	poll, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = poll.Rollback(context.Background()) }()
	var locked uuid.UUID
	if err := poll.QueryRow(ctx, `SELECT id FROM managed_endpoints WHERE id = $1 FOR UPDATE`, endpointB).Scan(&locked); err != nil {
		t.Fatalf("agent poll endpoint lock: %v", err)
	}
	service, err := NewService(harness.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	reconciled := make(chan error, 1)
	go func() { reconciled <- service.Reconcile(ctx) }()
	waitForBlockedBackend(ctx, t, harness)
	if _, err := poll.Exec(ctx, `UPDATE managed_endpoints SET last_seen_at = clock_timestamp() WHERE id = $1`, endpointB); err != nil {
		t.Fatalf("agent poll liveness update: %v", err)
	}
	if err := poll.Commit(ctx); err != nil {
		t.Fatalf("agent poll commit: %v", err)
	}
	if err := <-reconciled; err != nil {
		t.Fatalf("changed Reconcile() error = %v", err)
	}
	var status, confidence string
	var agentDeviceID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status, confidence, agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id = 'channel'`).Scan(&status, &confidence, &agentDeviceID); err != nil {
		t.Fatalf("read changed correlation: %v", err)
	}
	if status != mdm.CorrelationHigh || confidence != "high" || agentDeviceID != endpointB {
		t.Fatalf("changed correlation = %s/%s/%s", status, confidence, agentDeviceID)
	}
}

func TestReconcileClearsBindingWhenAgentResultDisappears(t *testing.T) {
	t.Parallel()
	harness := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ownerID, _ := seedDeviceReadSession(ctx, t, harness)
	endpointID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, created_at, enrollment_approving_owner_user_id, platform, homebrew_prefix) VALUES ($1, 'endpoint', 'test', 'active', clock_timestamp(), $2, 'macos', '/opt/homebrew')`, endpointID, ownerID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, serial_number, model_identifier, operating_system, os_version) VALUES ('channel', 'SERIAL', 'Mac15,6', 'macOS', '26.0')`); err != nil {
		t.Fatalf("seed MDM device: %v", err)
	}
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations (id, device_channel_id, agent_device_id, status, confidence, evidence, evidence_digest, evaluated_at) VALUES ($1, 'channel', $2, 'high', 'high', $3::jsonb, $4, clock_timestamp())`, uuid.New(), endpointID, string(evidence), digest[:]); err != nil {
		t.Fatalf("seed existing correlation: %v", err)
	}
	service, err := NewService(harness.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile() error = %v", err)
	}
	var agentIDNull bool
	var status, confidence string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT agent_device_id IS NULL, status, confidence FROM mdm_agent_device_correlations WHERE device_channel_id = 'channel'`).Scan(&agentIDNull, &status, &confidence); err != nil {
		t.Fatalf("read cleared correlation: %v", err)
	}
	if !agentIDNull || status != mdm.CorrelationUncorrelated || confidence != "none" {
		t.Fatalf("cleared correlation = null=%t/%s/%s", agentIDNull, status, confidence)
	}
}

func TestDeviceMDMReadCarriesUnavailableDeclarativeStateWithoutCorrelation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDeviceReadHarness(t)
	userID, sessionID := seedDeviceReadSession(ctx, t, harness)
	deviceID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES ($1,'uncorrelated','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, deviceID, userID); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(harness.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.Device(ctx, auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}, deviceID.String())
	if err != nil {
		t.Fatal(err)
	}
	if view.MDM.Status != "unavailable" || view.MDM.Declarative.Status != "unavailable" || len(view.MDM.Declarative.Channels) != 0 {
		t.Fatalf("view=%#v", view)
	}
}
