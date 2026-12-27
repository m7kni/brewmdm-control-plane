package deviceread

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func resolutionSession(t *testing.T, h *testdb.Harness, role string) auth.Session {
	t.Helper()
	ctx := context.Background()
	user, session := uuid.New(), uuid.New()
	if _, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{UserID: user, Role: role}); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("token:"+session.String())), sha256.Sum256([]byte("csrf:"+session.String()))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, session, user, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), session)
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
}
func resolutionAgent(t *testing.T, h *testdb.Harness, owner string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	agent, observation := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$3,'test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, owner, "agent-"+agent.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,clock_timestamp(),clock_timestamp(),$3,'{"hashRevision":"brewmdm.device-facts/v3","platform":"macos","collectedAt":"2026-10-01T12:00:00Z",
 "operatingSystem":{"name":"macOS","version":"14.0","build":"23A344"},
 "hardware":{"modelIdentifier":"Mac1","marketingName":null,"architecture":"arm64","chip":null,"physicalMemoryBytes":null,"storageCapacityBytes":null,"storageFreeBytes":null,"serialNumber":"SERIAL"},
 "runtime":{"uptimeSeconds":null,"lastBootAt":null,"locale":null,"timeZone":null},
 "security":{"systemIntegrityProtectionEnabled":null,"fileVaultEnabled":null,"gatekeeperEnabled":null,"firewallEnabled":null,"secureBoot":null,"xprotectVersion":null},
 "homebrewPrefixObservations":{"optHomebrew":"present","usrLocal":"present"}}'::jsonb)`, observation, agent, bytes.Repeat([]byte{0x44}, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,clock_timestamp(),clock_timestamp())`, agent, observation); err != nil {
		t.Fatal(err)
	}
	return agent
}
func TestCorrelationBindPreconditionsAndUnbind(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx := context.Background()
	admin := resolutionSession(t, h, "admin")
	operator := resolutionSession(t, h, "operator")
	auditor := resolutionSession(t, h, "auditor")
	agent := resolutionAgent(t, h, admin.UserID)
	channel := "correlation-a"
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResolveCorrelation(ctx, operator, channel, &agent, "resolution-operator-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Operator: %v", err)
	}
	if _, err := service.ResolveCorrelation(ctx, auditor, channel, &agent, "resolution-auditor-key"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Auditor: %v", err)
	}
	bound, err := service.ResolveCorrelation(ctx, admin, channel, &agent, "resolution-admin-bind-key")
	if err != nil || bound.Status != "verified" {
		t.Fatalf("bind %#v: %v", bound, err)
	}
	replay, err := service.ResolveCorrelation(ctx, admin, channel, &agent, "resolution-admin-bind-key")
	if err != nil || replay.Status != "verified" {
		t.Fatalf("replay %#v: %v", replay, err)
	}
	if _, err := service.ResolveCorrelation(ctx, admin, channel, nil, "resolution-admin-bind-key"); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed replay: %v", err)
	}
	other := "correlation-b"
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'DIFFERENT','Mac1','macOS','14.0')`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResolveCorrelation(ctx, admin, other, &agent, "resolution-duplicate-key"); !errors.Is(err, ErrAgentAlreadyCorrelated) {
		t.Fatalf("duplicate: %v", err)
	}
	unbound, err := service.ResolveCorrelation(ctx, admin, channel, nil, "resolution-admin-unbind-key")
	if err != nil || unbound.Status != "uncorrelated" {
		t.Fatalf("unbind %#v: %v", unbound, err)
	}
	if _, err := service.ResolveCorrelation(ctx, admin, other, &agent, "resolution-mismatch-key"); !errors.Is(err, ErrTupleMismatch) {
		t.Fatalf("tuple mismatch: %v", err)
	}
	var status string
	var agentID *uuid.UUID
	var resolutions, audits, triggers int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,agent_device_id,(SELECT count(*) FROM mdm_correlation_resolutions),(SELECT count(*) FROM audit_events WHERE event_type='mdm.correlation.resolved'),(SELECT count(*) FROM mdm_layer_triggers WHERE kind='correlation_resolution') FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&status, &agentID, &resolutions, &audits, &triggers); err != nil {
		t.Fatal(err)
	}
	if status != "uncorrelated" || agentID != nil || resolutions != 2 || audits != 2 || triggers != 2 {
		t.Fatalf("effects %s %v %d/%d/%d", status, agentID, resolutions, audits, triggers)
	}
}

func TestCorrelationDelayedUnbindRemainsLatestAfterAutomaticReconcile(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	admin := resolutionSession(t, h, "admin")
	bindAdmin := resolutionSession(t, h, "admin")
	agent := resolutionAgent(t, h, admin.UserID)
	channel := "correlation-delayed-unbind"
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	const unbindKey = "resolution-delayed-unbind-key"
	digest := sha256.Sum256([]byte("brewmdm.correlation.resolution.v1\x00" + unbindKey))
	holder, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := service.ResolveCorrelation(ctx, admin, channel, nil, unbindKey)
		result <- err
	}()
	// The digest lock stops unbind after it has read database time, while a
	// different bind key can pass the global and device locks and commit.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiters int
		if err := h.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND locktype='advisory' AND NOT granted`).Scan(&waiters); err != nil {
			t.Fatal(err)
		}
		if waiters > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("unbind did not reach the controlled digest lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := service.ResolveCorrelation(ctx, bindAdmin, channel, &agent, "resolution-later-bind-key"); err != nil {
		t.Fatalf("bind while unbind waits: %v", err)
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatalf("delayed unbind: %v", err)
	}
	var latest string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT resolution FROM mdm_correlation_resolutions WHERE device_channel_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1`, channel).Scan(&latest); err != nil {
		t.Fatal(err)
	}
	if latest != "unbind" {
		t.Fatalf("latest durable resolution = %s, want serialized unbind", latest)
	}
	if err := service.Reconcile(ctx); err != nil {
		t.Fatalf("automatic reconcile: %v", err)
	}
	var status string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status == "verified" {
		t.Fatal("automatic reconcile restored the superseded explicit bind")
	}
}

func TestVerifiedLinkSurvivesAnotherReport(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx := t.Context()
	admin := resolutionSession(t, h, "admin")
	agent := resolutionAgent(t, h, admin.UserID)
	const channel = "confirmed-mac"
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	suggestion, err := service.DeviceWithActions(ctx, admin, agent.String(), DeviceActions{FileVaultRotation: true, SetupAssistantRelease: true})
	if err != nil || suggestion.MDM.SuggestedDeviceChannelID != channel || suggestion.MDM.FileVaultRotation != nil || suggestion.MDM.SetupAssistantRelease != nil {
		t.Fatalf("suggestion missing or offered device actions: %+v, %v", suggestion.MDM, err)
	}
	view, err := service.Device(ctx, resolutionSession(t, h, "operator"), agent.String())
	if err != nil || view.MDM.Correlation == nil || view.MDM.Correlation.Status != "high" || view.MDM.SuggestedDeviceChannelID != "" {
		t.Fatalf("operator should see a suggestion without the target: %+v, %v", view.MDM, err)
	}
	if _, err := service.ResolveCorrelation(ctx, admin, channel, &agent, "confirm-first-agent"); err != nil {
		t.Fatal(err)
	}
	other := resolutionAgent(t, h, admin.UserID)
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	var linked *uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&status, &linked); err != nil || status != "verified" || linked == nil || *linked != agent {
		t.Fatalf("confirmed link after another report: %s, %v, %v", status, linked, err)
	}
	report, err := service.Device(ctx, admin, other.String())
	if err != nil || !report.MDM.ConflictingReport || report.MDM.Correlation != nil || report.MDM.Status != "unavailable" {
		t.Fatalf("second report should show a conflict without MDM data: %+v, %v", report.MDM, err)
	}
}

func TestOwnerCanConfirmOneOfTwoReports(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx := t.Context()
	admin := resolutionSession(t, h, "admin")
	agent := resolutionAgent(t, h, admin.UserID)
	resolutionAgent(t, h, admin.UserID)
	const channel = "choose-mac"
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	s, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if result, err := s.ResolveCorrelation(ctx, admin, channel, &agent, "choose-confirmed-agent"); err != nil || result.Status != "verified" {
		t.Fatalf("confirm one agent: %v, %v", result, err)
	}
}

func TestUnconfirmedConflictClearsWhenTheOtherReportLeaves(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	admin := resolutionSession(t, h, "admin")
	agent := resolutionAgent(t, h, admin.UserID)
	other := resolutionAgent(t, h, admin.UserID)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES('unbound','SERIAL','Mac1','macOS','14.0')`); err != nil {
		t.Fatal(err)
	}
	s, err := NewService(pool, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string, id *uuid.UUID) {
		t.Helper()
		if err := s.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
		var found bool
		if err := pool.QueryRow(ctx, `SELECT status=$1 AND agent_device_id IS NOT DISTINCT FROM $2::uuid FROM mdm_agent_device_correlations WHERE device_channel_id='unbound'`, want, id).Scan(&found); err != nil || !found {
			t.Fatalf("want %s, found=%t, %v", want, found, err)
		}
	}
	check("conflict", nil)
	if _, err := pool.Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=now() WHERE id=$1`, other); err != nil {
		t.Fatal(err)
	}
	check("high", &agent)
}

func TestAccessGroupCorrelation(t *testing.T) {
	h := startDeviceReadHarness(t)
	ctx := t.Context()
	owner := resolutionSession(t, h, "owner")
	scoped := resolutionSession(t, h, "operator")
	// Even a scoped custom role that manages groups cannot review links.
	testdb.AssignCustomRole(t, h, owner.UserID, scoped.UserID, string(authz.FleetRead), string(authz.DeviceGroupsRead), string(authz.DeviceGroupsManage))
	agent := resolutionAgent(t, h, owner.UserID)
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, scoped.UserID, agent.String())
	testdb.SetAccessRule(t, h, owner.UserID, group, `{"predicate":{"fact":"supervised","op":"equals","value":"true"}}`)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES('correlation-a','SERIAL','Mac1','macOS','14.0')`); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if view, err := service.Device(ctx, owner, agent.String()); err != nil || view.MDM.Correlation == nil || view.MDM.Correlation.Status != "high" {
		t.Fatalf("Owner did not see the tentative correlation: %+v, %v", view.MDM, err)
	}
	if view, err := service.Device(ctx, scoped, agent.String()); err != nil || view.Agent == nil || view.MDM.Correlation != nil {
		t.Fatalf("scoped reader did not get agent facts without the tentative correlation: %+v, %v", view.MDM, err)
	}
	if _, err := service.ResolveCorrelation(ctx, scoped, "correlation-a", &agent, uuid.NewString()); !errors.Is(err, ErrForbidden) {
		t.Errorf("limited link: %v", err)
	}
	if _, err := service.ResolveCorrelation(ctx, owner, "correlation-a", &agent, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResolveCorrelation(ctx, scoped, "correlation-a", nil, uuid.NewString()); !errors.Is(err, ErrForbidden) {
		t.Errorf("limited unlink: %v", err)
	}
	if view, err := service.Device(ctx, scoped, agent.String()); err != nil || view.MDM.Correlation == nil || view.MDM.Correlation.Status != "verified" {
		t.Fatalf("scoped reader did not see the verified correlation after the refused unlink: %+v, %v", view.MDM, err)
	}
}

func TestCorrelationBrowserResolutionHonoursGroupLease(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx := t.Context()
	admin := resolutionSession(t, h, "admin")
	agent := resolutionAgent(t, h, admin.UserID)
	const channel = "correlation-lease"
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}

	writer, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(context.Background()) }()
	if err := secrettarget.LockGroupWriter(ctx, writer); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResolveCorrelation(ctx, admin, channel, &agent, "correlation-lease-held-key"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ResolveCorrelation while LockGroupWriter held = %v, want ErrUnavailable", err)
	}
	var correlations int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&correlations); err != nil || correlations != 0 {
		t.Fatalf("correlation written while group lease held: count=%d err=%v", correlations, err)
	}
	if err := writer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	bound, err := service.ResolveCorrelation(ctx, admin, channel, &agent, "correlation-lease-released-key")
	if err != nil || bound.Status != "verified" {
		t.Fatalf("ResolveCorrelation after lease released = (%#v, %v), want verified", bound, err)
	}
}
