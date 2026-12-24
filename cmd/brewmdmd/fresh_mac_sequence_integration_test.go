package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/micromdm/plist"
)

const freshMacFixturePackageVersion = "2.4.0-wave.10.abcdef1-production"

type freshMacFixture struct {
	h       *testdb.Harness
	ctx     context.Context
	runner  *periodicMDMMaintenanceRunner
	session auth.Session
	userID  uuid.UUID
	sid     uuid.UUID
	prepID  string
	brewVer string
	agentID string
	brewPin string
	// rollout is a group whose automatic agent rollout is on. seedMac puts each
	// Mac in it; seedMacOutsideRollout does not.
	rollout uuid.UUID
}

func newFreshMacFixture(t *testing.T) freshMacFixture {
	t.Helper()
	h := startLedgerSchemaHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	t.Cleanup(cancel)

	userID, sid := uuid.New(), uuid.New()
	rawToken := bytes.Repeat([]byte{0x35}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	rawCSRF := bytes.Repeat([]byte{0x46}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), rawToken...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), rawCSRF...))
	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{userID}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, []any{sid, userID, tokenDigest[:], csrfDigest[:]}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)

	process := config.Config{PublicOrigin: "https://console.example.test", MDM: &config.MDMConfig{}}
	built, err := newMDMMaintenanceRuntimeWithOptionalPackages(process, h.ApplicationPool(), audit.NewPostgresAppender(), nil, nil, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner, ok := built.(*periodicMDMMaintenanceRunner)
	if !ok {
		t.Fatalf("maintenance runner = %T, want *periodicMDMMaintenanceRunner", built)
	}

	const tag = "v2.4.0-wave.10.abcdef1"
	const source = "m7kni/brewmdm-macos-agent"
	assets := make([]map[string]any, 0, 2)
	for _, prefix := range []string{"BrewMDM-Homebrew-Preparation-", "BrewMDM-"} {
		name := prefix + freshMacFixturePackageVersion + ".pkg"
		digest := sha256.Sum256([]byte(name))
		assets = append(assets, map[string]any{"name": name, "state": "uploaded", "size": len(name), "digest": "sha256:" + hex.EncodeToString(digest[:]),
			"browser_download_url": "https://github.com/" + source + "/releases/download/" + tag + "/" + name})
	}
	release, err := json.Marshal([]map[string]any{{"tag_name": tag, "assets": assets}})
	if err != nil {
		t.Fatal(err)
	}
	applications, ok := runner.heldAgentPackages.(*appinstall.Service)
	if !ok {
		t.Fatalf("package maintenance service = %T", runner.heldAgentPackages)
	}
	applications.WithFreshMacReleaseTransport(lifecycleTransportFixture(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.String() != "https://api.github.com/repos/"+source+"/releases?per_page=100" {
			t.Errorf("unexpected release request: %s %s", req.Method, req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(release))}, nil
	}))
	brewSHA := sha256.Sum256([]byte("synthetic official homebrew bytes"))
	prepID := "app.brewmdm.agent.production.homebrew-preparation"
	brewVer := "7.0.21"
	agentID := "app.brewmdm.agent.production"

	f := freshMacFixture{
		h:       h,
		ctx:     ctx,
		runner:  runner,
		session: auth.Session{ID: sid.String(), UserID: userID.String(), Scope: authz.GeneralSession},
		userID:  userID,
		sid:     sid,
		prepID:  prepID,
		brewVer: brewVer,
		agentID: agentID,
		brewPin: brewVer + " " + hex.EncodeToString(brewSHA[:]) + " 23",
	}
	f.rollout = f.createGroup(t, "Rollout Macs")
	f.saveRollout(t, f.rollout, f.createGroup(t, "New agents"))
	return f
}

func (f freshMacFixture) createGroup(t *testing.T, name string) uuid.UUID {
	t.Helper()
	group := uuid.New()
	tx, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	digest := sha256.Sum256([]byte(name))
	if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, group, name, f.userID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, group, name, digest[:], f.userID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return group
}

// saveRollout turns a group's automatic agent rollout on with a target group,
// or off when target is uuid.Nil.
func (f freshMacFixture) saveRollout(t *testing.T, group, target uuid.UUID) {
	t.Helper()
	value := `[false,null]`
	if target != uuid.Nil {
		value = `[true,"` + target.String() + `"]`
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 VALUES($1,$2::jsonb,1,$3,$4,clock_timestamp())
 ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, revision=runtime_settings.revision+1, updated_at=EXCLUDED.updated_at`, runtimesettings.AgentRolloutKey(group), value, f.userID, f.sid); err != nil {
		t.Fatal(err)
	}
}

func (f freshMacFixture) saveSetting(t *testing.T, key, value string) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 VALUES($1,$2,1,$3,$4,clock_timestamp())
 ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, revision=runtime_settings.revision+1, updated_at=EXCLUDED.updated_at`, key, encoded, f.userID, f.sid); err != nil {
		t.Fatal(err)
	}
}

type enrolledMac struct {
	enrolment uuid.UUID
	channel   string
	signer    []byte
}

func (f freshMacFixture) seedMac(t *testing.T, supervised, enableDDM bool) enrolledMac {
	t.Helper()
	mac := f.seedMacOutsideRollout(t, supervised, enableDDM)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, f.rollout, mac.enrolment); err != nil {
		t.Fatal(err)
	}
	return mac
}

func (f freshMacFixture) seedMacOutsideRollout(t *testing.T, supervised, enableDDM bool) enrolledMac {
	t.Helper()
	enrolment := uuid.New()
	channel := "fresh-mac-" + uuid.NewString()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	signer, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certDigest := sha256.Sum256(signer)
	challengeDigest := sha256.Sum256(append([]byte("fresh-mac-profile:"), signer...))

	for _, stmt := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, []any{channel}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised,ddm_client_capabilities)
 VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',$3,'{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.package"]}}}')`, []any{enrolment, channel, supervised}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{enrolment}},
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challengeDigest[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, []any{challengeDigest[:]}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')`, []any{certDigest[:], signer, channel}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{certDigest[:], challengeDigest[:]}},
		{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, []any{channel, certDigest[:]}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, stmt.sql, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	mac := enrolledMac{enrolment: enrolment, channel: channel, signer: signer}
	f.observeSupervision(t, mac, supervised)
	if enableDDM {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fresh-mac-fixture')`, enrolment); err != nil {
			t.Fatal(err)
		}
		f.reportPackages(t, mac)
	}
	return mac
}

func (f freshMacFixture) observeSupervision(t *testing.T, mac enrolledMac, supervised bool) {
	t.Helper()
	delivery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.session, mac.enrolment.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool())
	if _, err := queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Idle"}); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"CommandUUID": delivery.CommandUUID, "Status": "Acknowledged", "UDID": mac.channel, "QueryResponses": map[string]any{"ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": supervised}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(f.ctx, mac.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: delivery.CommandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
}

func (f freshMacFixture) reportPackages(t *testing.T, mac enrolledMac, packages ...map[string]any) {
	t.Helper()
	items := make([]any, 0, len(packages))
	for _, item := range packages {
		items = append(items, item)
	}
	capabilities := map[string]any{"supported-payloads": map[string]any{"declarations": map[string]any{"activations": []any{"com.apple.activation.simple"}, "configurations": []any{"com.apple.configuration.package"}}}}
	payload, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"package.list": items, "management.client-capabilities": capabilities}, "Errors": []any{}, "FullReport": true})
	if err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if _, err := engine.Serve(f.ctx, declarative.Request{
		EnrolmentID:           mac.enrolment,
		Channel:               mdmboundary.EnrolmentChannel{NormalisedID: mac.channel, DeviceChannelID: mac.channel, Type: "device"},
		SignerCertificateDER:  mac.signer,
		RequireIssuedIdentity: true,
		Endpoint:              "status",
		Data:                  payload,
	}); err != nil {
		t.Fatal(err)
	}
}

func (f freshMacFixture) sequence(t *testing.T, mac enrolledMac) map[string]appinstall.SequenceStepStatus {
	t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	var generation uuid.UUID
	if err := tx.QueryRow(f.ctx, `SELECT d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, mac.enrolment).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	steps, err := appinstall.ReadAgentPackageSequenceTx(f.ctx, tx, mac.enrolment, generation)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]appinstall.SequenceStepStatus{}
	for _, step := range steps {
		out[step.Step] = step
	}
	return out
}

func (f freshMacFixture) currentDeliveryID(t *testing.T, mac enrolledMac, bundle string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_agent_package_deliveries WHERE enrolment_id=$1 AND bundle_identifier=$2 AND route='declaration' AND superseded_at IS NULL`, mac.enrolment, bundle).Scan(&id); err != nil {
		t.Fatalf("read current delivery for %s: %v", bundle, err)
	}
	return id
}

func (f freshMacFixture) deliveryCount(t *testing.T, mac enrolledMac) int {
	t.Helper()
	var count int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_agent_package_deliveries WHERE enrolment_id=$1`, mac.enrolment).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func assertSequenceStep(t *testing.T, steps map[string]appinstall.SequenceStepStatus, step, wantState, wantReason string) {
	t.Helper()
	got, ok := steps[step]
	gotReason := ""
	if ok && got.Reason != nil {
		gotReason = *got.Reason
	}
	if !ok || got.State != wantState || gotReason != wantReason {
		t.Fatalf("%s step = %+v (reason %q); want %s, reason %q", step, got, gotReason, wantState, wantReason)
	}
}

func TestFreshMacSequenceStartsAutomaticallyAtEnrolmentAndConverges(t *testing.T) {
	t.Parallel()
	f := newFreshMacFixture(t)
	mac := f.seedMac(t, true, true)

	// A channel release is not approval to deliver Homebrew.
	f.runner.reconcileAgentPackageInstall(f.ctx)
	if got := f.deliveryCount(t, mac); got != 0 {
		t.Fatalf("deliveries without Homebrew approval = %d, want 0", got)
	}

	// The Homebrew pin completes the fleet policy; the public reading of the
	// channel supplies the matching signed preparation and agent pins.
	f.saveSetting(t, "mdm.homebrewInstaller.pin", f.brewPin)

	f.runner.reconcileAgentPackageInstall(f.ctx)
	steps := f.sequence(t, mac)
	assertSequenceStep(t, steps, appinstall.StepPreparation, appinstall.SequenceSent, "")
	assertSequenceStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceHeld, appinstall.SequenceWaitingForPreparation)
	assertSequenceStep(t, steps, appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceWaitingForHomebrew)

	prepDelivery := f.currentDeliveryID(t, mac, f.prepID)
	var holdCount int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_agent_package_holds WHERE enrolment_id=$1 AND ended_at IS NULL`, mac.enrolment).Scan(&holdCount); err != nil || holdCount != 2 {
		t.Fatalf("live holds after start = %d (%v), want 2", holdCount, err)
	}

	// Running maintenance again before the Mac reports preparation installed is idempotent.
	f.runner.reconcileAgentPackageInstall(f.ctx)
	if got := f.deliveryCount(t, mac); got != 1 {
		t.Fatalf("deliveries after second idle sweep = %d, want 1", got)
	}

	// Mac reports preparation installed: Homebrew is released under its pinned official URL.
	f.reportPackages(t, mac, map[string]any{
		"identifier":             f.prepID,
		"declaration-identifier": "app.brewmdm.agent-package." + prepDelivery.String(),
		"version":                freshMacFixturePackageVersion,
		"state":                  "installed",
	})
	f.runner.reconcileAgentPackageInstall(f.ctx)
	steps = f.sequence(t, mac)
	assertSequenceStep(t, steps, appinstall.StepPreparation, appinstall.SequenceInstalled, "")
	assertSequenceStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceSent, "")
	assertSequenceStep(t, steps, appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceWaitingForHomebrew)

	brewDelivery := f.currentDeliveryID(t, mac, appinstall.HomebrewPackageIdentifier)
	var brewURL string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT package_url FROM mdm_agent_package_deliveries WHERE id=$1`, brewDelivery).Scan(&brewURL); err != nil {
		t.Fatal(err)
	}
	if brewURL != appinstall.HomebrewInstallerURL(f.brewVer) {
		t.Fatalf("released Homebrew URL = %q, want %q", brewURL, appinstall.HomebrewInstallerURL(f.brewVer))
	}

	// If Homebrew fails, the agent stays held and maintenance does not loop or overwrite it.
	f.reportPackages(t, mac,
		map[string]any{"identifier": f.prepID, "declaration-identifier": "app.brewmdm.agent-package." + prepDelivery.String(), "version": freshMacFixturePackageVersion, "state": "installed"},
		map[string]any{"identifier": appinstall.HomebrewPackageIdentifier, "declaration-identifier": "app.brewmdm.agent-package." + brewDelivery.String(), "state": "failed"},
	)
	f.runner.reconcileAgentPackageInstall(f.ctx)
	assertSequenceStep(t, f.sequence(t, mac), appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceHomebrewFailed)
	if got := f.deliveryCount(t, mac); got != 2 {
		t.Fatalf("deliveries after failed Homebrew = %d, want 2", got)
	}

	// Once Homebrew is reported installed, the agent package is released automatically.
	f.reportPackages(t, mac,
		map[string]any{"identifier": f.prepID, "declaration-identifier": "app.brewmdm.agent-package." + prepDelivery.String(), "version": freshMacFixturePackageVersion, "state": "installed"},
		map[string]any{"identifier": appinstall.HomebrewPackageIdentifier, "declaration-identifier": "app.brewmdm.agent-package." + brewDelivery.String(), "version": f.brewVer, "state": "installed"},
	)
	f.runner.reconcileAgentPackageInstall(f.ctx)
	steps = f.sequence(t, mac)
	assertSequenceStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceInstalled, "")
	assertSequenceStep(t, steps, appinstall.StepAgent, appinstall.SequenceSent, "")
	_ = f.currentDeliveryID(t, mac, f.agentID)
}

func TestFreshMacSequenceSkipsIneligibleAndConnectedMacsAndStartsOnReenrolment(t *testing.T) {
	t.Parallel()
	f := newFreshMacFixture(t)
	f.saveSetting(t, "mdm.homebrewInstaller.pin", f.brewPin)

	unsupervised := f.seedMac(t, false, true)
	noDDM := f.seedMac(t, true, false)
	connected := f.seedMac(t, true, true)
	alreadyInstalled := f.seedMac(t, true, true)
	f.reportPackages(t, alreadyInstalled, map[string]any{
		"identifier":             f.agentID,
		"declaration-identifier": "example.test.existing-agent",
		"version":                freshMacFixturePackageVersion,
		"state":                  "installed",
	})
	endpointID := uuid.New()
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
 VALUES ($1, 'Connected Mac', 'test', 'active', $2, clock_timestamp(), 'macos', '/opt/homebrew')`, endpointID, f.userID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_setup_agent_contacts(endpoint_id, enrolment_id, authentication_generation, contacted_at)
 SELECT $1, e.id, d.authentication_generation, clock_timestamp() FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, endpointID, connected.enrolment); err != nil {
		t.Fatal(err)
	}

	f.runner.reconcileAgentPackageInstall(f.ctx)
	for name, mac := range map[string]enrolledMac{
		"unsupervised":      unsupervised,
		"no-ddm":            noDDM,
		"connected":         connected,
		"already installed": alreadyInstalled,
	} {
		if got := f.deliveryCount(t, mac); got != 0 {
			t.Fatalf("%s Mac received %d deliveries, want 0", name, got)
		}
	}

	// Re-enrolling the previously connected Mac in a new authentication generation starts a fresh sequence.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, connected.channel); err != nil {
		t.Fatal(err)
	}
	f.observeSupervision(t, connected, true)
	f.reportPackages(t, connected)
	f.runner.reconcileAgentPackageInstall(f.ctx)
	steps := f.sequence(t, connected)
	assertSequenceStep(t, steps, appinstall.StepPreparation, appinstall.SequenceSent, "")
	assertSequenceStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceHeld, appinstall.SequenceWaitingForPreparation)
	assertSequenceStep(t, steps, appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceWaitingForHomebrew)
}

// The agent package goes only to Macs in a group with automatic agent rollout
// on (#4408). Turning the setting off stops the steps that have not been sent.
func TestFreshMacSequenceIsLimitedToRolloutGroups(t *testing.T) {
	t.Parallel()
	f := newFreshMacFixture(t)
	f.saveSetting(t, "mdm.homebrewInstaller.pin", f.brewPin)
	target := f.createGroup(t, "Later agents")
	inside := f.seedMac(t, true, true)
	outside := f.seedMacOutsideRollout(t, true, true)

	f.runner.reconcileAgentPackageInstall(f.ctx)
	if got := f.deliveryCount(t, outside); got != 0 {
		t.Fatalf("Mac outside every rollout group received %d deliveries, want 0", got)
	}
	assertSequenceStep(t, f.sequence(t, inside), appinstall.StepPreparation, appinstall.SequenceSent, "")

	// Off: the Mac reports preparation installed, and Homebrew still waits.
	f.saveRollout(t, f.rollout, uuid.Nil)
	prepared := map[string]any{
		"identifier":             f.prepID,
		"declaration-identifier": "app.brewmdm.agent-package." + f.currentDeliveryID(t, inside, f.prepID).String(),
		"version":                freshMacFixturePackageVersion,
		"state":                  "installed",
	}
	f.reportPackages(t, inside, prepared)
	f.runner.reconcileAgentPackageInstall(f.ctx)
	if got := f.deliveryCount(t, inside); got != 1 {
		t.Fatalf("deliveries after the rollout was turned off = %d, want only the preparation package", got)
	}

	// On again: the waiting step continues.
	f.saveRollout(t, f.rollout, target)
	f.runner.reconcileAgentPackageInstall(f.ctx)
	assertSequenceStep(t, f.sequence(t, inside), appinstall.StepHomebrew, appinstall.SequenceSent, "")
}
