package checkin

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

const (
	checkoutDeclarativeLayerChannel = "fixture-checkout-ddm-layer-replay"
	checkoutDeclarativeOrigin       = "https://mdm-assets.example.test"
	ownerReleaseLayerChannel        = "fixture-owner-release-layer-replay"
	identicalCancelChannel          = "fixture-identical-cancel-replay"
)

func checkoutDeclarativeServices(t *testing.T, f *policyFixture, channel string) (*profiles.Service, *profiles.PostgresStore, *layercompose.Authoring, *layercompose.Worker, *declarative.PostgresEngine) {
	t.Helper()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='26.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET supervised=true WHERE device_channel_id=$1 AND user_channel_id IS NULL`, channel); err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	profileStore := profiles.NewPostgresStore(f.h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{
		DeclarativeEnabled:            true,
		DDMStatusSubscriptionsEnabled: true,
		ProfileHostReady:              true,
		ProfileOrigin:                 checkoutDeclarativeOrigin,
	})
	service, err := profiles.NewService(profileStore, validator)
	if err != nil {
		t.Fatal(err)
	}
	authoring := layercompose.NewAuthoring(f.h.ApplicationPool(), validator, nil)
	service.SetLayerAdapter(authoring)
	worker := layercompose.NewWorker(f.h.ApplicationPool(), profileStore, nil)
	t.Cleanup(func() { _ = worker.Close() })
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).
		WithStatusSubscriptionsEnabled(true).
		WithProfileStatusObserver(profileStore.ObserveDeclarationStatus)
	return service, profileStore, authoring, worker, engine
}

func reportDeclarativeProfileCapabilities(t *testing.T, f *policyFixture, engine *declarative.PostgresEngine, enrolment uuid.UUID, channel string, signer *x509.Certificate) {
	t.Helper()
	status := []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.legacy","com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"]},"status-items":["device.operating-system.version"]}}},"Errors":[]}`)
	if _, err := engine.Serve(f.ctx, declarative.Request{
		EnrolmentID:          enrolment,
		Channel:              mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"},
		Endpoint:             "status",
		Data:                 status,
		SignerCertificateDER: signer.Raw,
	}); err != nil {
		t.Fatalf("report client capabilities: %v", err)
	}
}

func enableDeclarativeWithOperatorActivation(t *testing.T, f *policyFixture, owner auth.Session, enrolment uuid.UUID, identifier string) uuid.UUID {
	t.Helper()
	pool := f.h.ApplicationPool()
	declaration, err := declarative.NewPostgresEngine(pool, false).Save(f.ctx, declarative.SaveRequest{
		DeclarationClass: "activation",
		DeclarationType:  "com.apple.activation.simple",
		Identifier:       identifier,
		Payload:          []byte(`{"StandardConfigurations":[]}`),
		EnrolmentIDs:     []uuid.UUID{enrolment},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), false).Enable(f.ctx, owner, enrolment.String(), "enable-ddm-"+enrolment.String())
	if err != nil || result.Status != 202 {
		t.Fatalf("enable declarative management: status=%d err=%v", result.Status, err)
	}
	return declaration
}

func settleLayerWorker(t *testing.T, f *policyFixture, worker *layercompose.Worker, enrolment uuid.UUID) {
	t.Helper()
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	var settled bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT dirty_seq=evaluated_seq AND retry_after IS NULL FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&settled); err != nil || !settled {
		t.Fatalf("layer worker did not settle: settled=%v err=%v", settled, err)
	}
}

func completeDeclarativeLayerProfile(t *testing.T, f *policyFixture, queue *mdmcommand.PostgresQueue, engine *declarative.PostgresEngine, enrolment uuid.UUID, channel, identifier string, raw []byte, signer *x509.Certificate) (uuid.UUID, int64, string) {
	t.Helper()
	pool := f.h.ApplicationPool()
	var assignment, profileID uuid.UUID
	var generation int64
	var applyCommand, profileUUID, cfgIdentifier, cfgToken, actIdentifier, actToken string
	var assetToken *string
	if err := pool.QueryRow(f.ctx, `SELECT a.id,a.generation,a.desired_profile_id,p.profile_uuid::text,c.command_uuid,cfg.identifier,cr.server_token,act.identifier,ar.server_token,ra.asset_server_token
FROM mdm_profile_assignments a
JOIN mdm_profiles p ON p.id=a.desired_profile_id
JOIN mdm_declarations cfg ON cfg.id=a.profile_declaration_id
JOIN mdm_declaration_revisions cr ON cr.id=cfg.current_revision_id
JOIN mdm_declarations act ON act.identifier=cfg.identifier||'.activation' AND act.origin='profile_route'
JOIN mdm_declaration_revisions ar ON ar.id=act.current_revision_id
JOIN mdm_profile_route_actions ra ON ra.assignment_id=a.id AND ra.generation=a.generation AND ra.action='declarative_apply'
JOIN mdm_profile_command_ownership o ON o.action_id=ra.id
JOIN mdm_enrolment_queue q ON q.id=o.queue_id
JOIN mdm_commands c ON c.id=q.command_id
WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND q.state='queued' AND c.request_type='DeclarativeManagement'`, enrolment, identifier).Scan(&assignment, &generation, &profileID, &profileUUID, &applyCommand, &cfgIdentifier, &cfgToken, &actIdentifier, &actToken, &assetToken); err != nil {
		t.Fatalf("queued declarative apply for %s: %v", identifier, err)
	}
	fetched, err := profiledelivery.NewPostgresRepository(f.h.AssetPool(), checkoutDeclarativeOrigin).Profile(f.ctx, profileID, signer.Raw, sha256.Sum256(signer.Raw))
	if err != nil || !bytes.Equal(fetched.Bytes, raw) {
		t.Fatalf("declarative profile download for %s failed: err=%v", identifier, err)
	}
	empty := []byte(`<plist version="1.0"><dict/></plist>`)
	serveDeclarativeLayerApply(t, f, queue, enrolment, applyCommand)
	if _, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: applyCommand, Raw: empty}); err != nil {
		t.Fatal(err)
	}
	active := func(identifier, token string) map[string]any {
		return map[string]any{"identifier": identifier, "server-token": token, "active": true, "valid": "valid"}
	}
	declarations := map[string]any{
		"activations":    []any{active(actIdentifier, actToken)},
		"configurations": []any{active(cfgIdentifier, cfgToken)},
	}
	if assetToken != nil {
		declarations["assets"] = []any{active(cfgIdentifier+".asset", *assetToken)}
		declarations["management"] = []any{}
	}
	statusBody, err := json.Marshal(map[string]any{
		"StatusItems": map[string]any{"management.declarations": declarations},
		"Errors":      []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(f.ctx, declarative.Request{
		EnrolmentID:          enrolment,
		Channel:              mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"},
		Endpoint:             "status",
		Data:                 statusBody,
		SignerCertificateDER: signer.Raw,
	}); err != nil {
		t.Fatalf("report active declarative profile status: %v", err)
	}
	var obsCommand string
	if err := pool.QueryRow(f.ctx, `SELECT c.command_uuid
FROM mdm_profile_route_actions ra
JOIN mdm_profile_command_ownership o ON o.action_id=ra.id
JOIN mdm_enrolment_queue q ON q.id=o.queue_id
JOIN mdm_commands c ON c.id=q.command_id
WHERE ra.assignment_id=$1 AND ra.generation=$2 AND ra.action='declarative_observation' AND q.state='queued'`, assignment, generation).Scan(&obsCommand); err != nil {
		t.Fatalf("queued declarative observation ProfileList for %s: %v", identifier, err)
	}
	reply, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	for attempts := 0; err == nil && attempts < 16 && reply.Command != nil && reply.Command.UUID != obsCommand; attempts++ {
		reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Error", CommandUUID: reply.Command.UUID, Raw: empty})
	}
	if err != nil || reply.Command == nil || reply.Command.UUID != obsCommand {
		t.Fatalf("serve declarative observation for %s: %#v err=%v", identifier, reply, err)
	}
	profileListRaw, err := plist.Marshal(map[string]any{
		"ProfileList": []any{
			map[string]any{
				"PayloadIdentifier": identifier,
				"PayloadUUID":       profileUUID,
				"Source":            "Declarative Device Management",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: obsCommand, Raw: profileListRaw}); err != nil {
		t.Fatal(err)
	}
	var effective bool
	if err := pool.QueryRow(f.ctx, `SELECT transition_state='effective' AND effective_profile_id=desired_profile_id AND effective_route='declarative' FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&effective); err != nil || !effective {
		t.Fatalf("declarative profile %s did not become effective: effective=%v err=%v", identifier, effective, err)
	}
	return assignment, generation, applyCommand
}

func serveDeclarativeLayerApply(t *testing.T, f *policyFixture, queue *mdmcommand.PostgresQueue, enrolment uuid.UUID, applyCommand string) {
	t.Helper()
	empty := []byte(`<plist version="1.0"><dict/></plist>`)
	reply, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	for attempts := 0; err == nil && attempts < 16 && reply.Command != nil && reply.Command.UUID != applyCommand; attempts++ {
		status := "Error"
		if reply.Command.RequestType == "DeclarativeManagement" {
			status = "Acknowledged"
		}
		reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: status, CommandUUID: reply.Command.UUID, Raw: empty})
	}
	if err != nil || reply.Command == nil || reply.Command.UUID != applyCommand {
		t.Fatalf("serve declarative apply: %#v err=%v", reply, err)
	}
}

func manifestHasIdentifier(t *testing.T, f *policyFixture, enrolment uuid.UUID, identifier string) (bool, string) {
	t.Helper()
	var token string
	var raw []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT declarations_token,manifest FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolment).Scan(&token, &raw); err != nil {
		t.Fatalf("read stored manifest: %v", err)
	}
	var manifest declarative.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("decode stored manifest: %v", err)
	}
	for _, list := range [][]declarative.Item{
		manifest.Declarations.Activations,
		manifest.Declarations.Configurations,
		manifest.Declarations.Assets,
		manifest.Declarations.Management,
	} {
		for _, item := range list {
			if item.Identifier == identifier {
				return true, token
			}
		}
	}
	return false, token
}

func TestSignedCheckOutDeclarativeLayerReplay(t *testing.T) {
	for _, mode := range []string{"invalidate", "raw-before-capabilities", "raw-after-capabilities", "group-after-capabilities", "left-group"} {
		t.Run(mode, func(t *testing.T) { checkSignedCheckOutDeclarativeLayerReplay(t, mode) })
	}
}

func checkSignedCheckOutDeclarativeLayerReplay(t *testing.T, mode string) {
	t.Helper()
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	old, oldCert, enrolment := f.device(t, checkoutDeclarativeLayerChannel)
	service, profileStore, authoring, worker, engine := checkoutDeclarativeServices(t, f, checkoutDeclarativeLayerChannel)
	owner := reenrolmentOwner(t, f)
	const (
		operatorActivation = "com.example.checkout-keep-operator"
		profileIdentifier  = "com.example.checkout-ddm-standing"
	)
	operatorDeclaration := enableDeclarativeWithOperatorActivation(t, f, owner, enrolment, operatorActivation)
	reportDeclarativeProfileCapabilities(t, f, engine, enrolment, checkoutDeclarativeLayerChannel, oldCert)

	raw := checkoutReplayProfile(t, profileIdentifier)
	group := uuid.New()
	if mode == "group-after-capabilities" || mode == "left-group" {
		publishReenrolmentGroup(t, f, owner, group, 1, []uuid.UUID{enrolment})
		if _, err := authoring.SetGroupPriority(f.ctx, owner, group, 20, "checkout-ddm-group-priority"); err != nil {
			t.Fatal(err)
		}
		if _, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Standing DDM group", ProfileRaw: raw}, "checkout-ddm-group-assignment"); err != nil {
			t.Fatal(err)
		}
	} else {
		if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "checkout-ddm-raw-upload"); err != nil {
			t.Fatal(err)
		}
	}
	settleLayerWorker(t, f, worker, enrolment)
	queue := mdmcommand.NewPostgresQueue(pool, profileStore.ObserveCommandResult).WithProfilePollGuard(profileStore.GuardQueuedCommands)
	assignment, oldGeneration, oldApplyCommand := completeDeclarativeLayerProfile(t, f, queue, engine, enrolment, checkoutDeclarativeLayerChannel, profileIdentifier, raw, oldCert)

	cfgIdentifier := "com.brewmdm.profile." + assignment.String()
	actIdentifier := cfgIdentifier + ".activation"

	requireSignedStatus(f.ctx, t, old, signedCheckOut(checkoutDeclarativeLayerChannel), 200)

	if mode == "invalidate" {
		var effective, hasDeclaration, operatorAssigned bool
		var profileRouteAssigned, statusSubAssigned int
		if err := pool.QueryRow(f.ctx, `SELECT
a.transition_state='effective' OR a.effective_profile_id IS NOT NULL OR a.effective_route IS NOT NULL,
a.profile_declaration_id IS NOT NULL,
EXISTS(SELECT 1 FROM mdm_declaration_assignments WHERE enrolment_id=$1 AND declaration_id=$3),
(SELECT count(*) FROM mdm_declaration_assignments da JOIN mdm_declarations d ON d.id=da.declaration_id WHERE da.enrolment_id=$1 AND d.origin='profile_route'),
(SELECT count(*) FROM mdm_declaration_assignments da JOIN mdm_declarations d ON d.id=da.declaration_id WHERE da.enrolment_id=$1 AND d.origin='status_subscription')
FROM mdm_profile_assignments a WHERE a.id=$2`, enrolment, assignment, operatorDeclaration).Scan(&effective, &hasDeclaration, &operatorAssigned, &profileRouteAssigned, &statusSubAssigned); err != nil {
			t.Fatal(err)
		}
		if effective || hasDeclaration || profileRouteAssigned != 0 || !operatorAssigned || statusSubAssigned != 2 {
			t.Fatalf("CheckOut state: effective=%v hasDeclaration=%v profileRouteAssigned=%d operatorAssigned=%v statusSubAssigned=%d", effective, hasDeclaration, profileRouteAssigned, operatorAssigned, statusSubAssigned)
		}
		if listed, _ := manifestHasIdentifier(t, f, enrolment, cfgIdentifier); listed {
			t.Fatalf("CheckOut left profile-route configuration %s in stored manifest", cfgIdentifier)
		}
		if listed, _ := manifestHasIdentifier(t, f, enrolment, actIdentifier); listed {
			t.Fatalf("CheckOut left profile-route activation %s in stored manifest", actIdentifier)
		}
		if listed, _ := manifestHasIdentifier(t, f, enrolment, operatorActivation); !listed {
			t.Fatalf("CheckOut dropped unrelated operator declaration %s from stored manifest", operatorActivation)
		}
		return
	}

	_, tokenAfterCheckOut := manifestHasIdentifier(t, f, enrolment, cfgIdentifier)
	if mode == "left-group" {
		publishReenrolmentGroup(t, f, owner, group, 2, nil)
	}

	fresh, freshCert := issuedSignerTransport(t, f.h, f.server)
	requireSignedStatus(f.ctx, t, fresh, raceAuthenticate(checkoutDeclarativeLayerChannel), 200)
	requireSignedStatus(f.ctx, t, fresh, raceToken(t, checkoutDeclarativeLayerChannel, "ddm-reenrol"), 200)
	requireReenrolmentInventory(t, f, enrolment)

	if mode == "left-group" {
		if listed, _ := manifestHasIdentifier(t, f, enrolment, cfgIdentifier); listed {
			t.Fatalf("revoked group profile declaration %s remained in manifest at re-enrolment", cfgIdentifier)
		}
		settleLayerWorker(t, f, worker, enrolment)
		var desired bool
		var state string
		var liveDeliveries int
		if err := pool.QueryRow(f.ctx, `SELECT a.desired_present,a.transition_state,
(SELECT count(*) FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE o.assignment_id=a.id AND q.state IN ('queued','in_flight') AND c.request_type IN ('InstallProfile','DeclarativeManagement','ProfileList'))
FROM mdm_profile_assignments a WHERE a.id=$1`, assignment).Scan(&desired, &state, &liveDeliveries); err != nil {
			t.Fatal(err)
		}
		if desired || state == "declarative_withdrawal_observation_pending" || liveDeliveries != 0 {
			t.Fatalf("revoked group profile after CheckOut: desired=%v state=%s liveDeliveries=%d", desired, state, liveDeliveries)
		}
		return
	}

	if mode == "raw-before-capabilities" {
		// The composer ticks before G2 client capabilities arrive. With the old
		// profile-route declaration cleared at CheckOut, it must queue
		// InstallProfile directly instead of entering declarative withdrawal.
		settleLayerWorker(t, f, worker, enrolment)
		var state, route string
		if err := pool.QueryRow(f.ctx, `SELECT transition_state,desired_route FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&state, &route); err != nil {
			t.Fatal(err)
		}
		if route != "imperative" || state != "imperative_install_pending" {
			t.Fatalf("expected immediate imperative fallback after CheckOut before capabilities, got route=%s state=%s", route, state)
		}
		checkoutInstall(t, f, queue, enrolment, profileIdentifier, "Acknowledged")
		var effective bool
		if err := pool.QueryRow(f.ctx, `SELECT transition_state='effective' AND effective_profile_id=desired_profile_id AND generation>$2 FROM mdm_profile_assignments WHERE id=$1`, assignment, oldGeneration).Scan(&effective); err != nil || !effective {
			t.Fatalf("re-enrolment before capabilities did not restore effective profile: effective=%v err=%v", effective, err)
		}
		return
	}

	// Mac finishes its owed sync and reports G2 capabilities before the composer ticks.
	reportDeclarativeProfileCapabilities(t, f, engine, enrolment, checkoutDeclarativeLayerChannel, freshCert)
	settleLayerWorker(t, f, worker, enrolment)
	listed, tokenAfterReplay := manifestHasIdentifier(t, f, enrolment, cfgIdentifier)
	if !listed || tokenAfterReplay == tokenAfterCheckOut {
		t.Fatalf("declarative replay did not publish a new manifest token: listed=%v sameToken=%v", listed, tokenAfterReplay == tokenAfterCheckOut)
	}
	_, newGeneration, newApplyCommand := completeDeclarativeLayerProfile(t, f, queue, engine, enrolment, checkoutDeclarativeLayerChannel, profileIdentifier, raw, freshCert)
	if newGeneration <= oldGeneration || newApplyCommand == oldApplyCommand {
		t.Fatalf("declarative replay did not advance generation/command: gen %d->%d sameCmd=%v", oldGeneration, newGeneration, newApplyCommand == oldApplyCommand)
	}
}

func TestOwnerReleaseStandingLayerReplay(t *testing.T) {
	for _, mode := range []string{"imperative", "declarative"} {
		t.Run(mode, func(t *testing.T) { checkOwnerReleaseStandingLayerReplay(t, mode) })
	}
}

func checkOwnerReleaseStandingLayerReplay(t *testing.T, mode string) {
	t.Helper()
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	_, oldCert, enrolment := f.device(t, ownerReleaseLayerChannel)
	owner := reenrolmentOwner(t, f)
	const identifier = "com.example.owner-release-standing"
	raw := checkoutReplayProfile(t, identifier)

	var service *profiles.Service
	var profileStore *profiles.PostgresStore
	var worker *layercompose.Worker
	var engine *declarative.PostgresEngine
	if mode == "declarative" {
		service, profileStore, _, worker, engine = checkoutDeclarativeServices(t, f, ownerReleaseLayerChannel)
		enableDeclarativeWithOperatorActivation(t, f, owner, enrolment, "com.example.owner-release-keep")
		reportDeclarativeProfileCapabilities(t, f, engine, enrolment, ownerReleaseLayerChannel, oldCert)
	} else {
		if _, err := pool.Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='14.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, ownerReleaseLayerChannel); err != nil {
			t.Fatal(err)
		}
		validator, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		profileStore = profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
		service, err = profiles.NewService(profileStore, validator)
		if err != nil {
			t.Fatal(err)
		}
		authoring := layercompose.NewAuthoring(pool, validator, nil)
		service.SetLayerAdapter(authoring)
		worker = layercompose.NewWorker(pool, profileStore, nil)
		t.Cleanup(func() { _ = worker.Close() })
	}

	if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "owner-release-upload"); err != nil {
		t.Fatal(err)
	}
	settleLayerWorker(t, f, worker, enrolment)
	queue := mdmcommand.NewPostgresQueue(pool, profileStore.ObserveCommandResult).WithProfilePollGuard(profileStore.GuardQueuedCommands)

	var assignment uuid.UUID
	var oldGeneration int64
	if mode == "declarative" {
		assignment, oldGeneration, _ = completeDeclarativeLayerProfile(t, f, queue, engine, enrolment, ownerReleaseLayerChannel, identifier, raw, oldCert)
	} else {
		checkoutInstall(t, f, queue, enrolment, identifier, "Acknowledged")
		if err := pool.QueryRow(f.ctx, `SELECT id,generation FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2 AND transition_state='effective'`, enrolment, identifier).Scan(&assignment, &oldGeneration); err != nil {
			t.Fatalf("imperative profile did not become effective before release: %v", err)
		}
	}

	custody, err := onboarding.NewPostgresCustody(pool, f.custody)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := enrolmentlife.New(enrolmentlife.Config{
		Pool:         pool,
		Audit:        audit.NewPostgresAppender(),
		Custody:      custody,
		Signer:       refusingProfileSigner{},
		SigningChain: []*x509.Certificate{oldCert},
		Topic:        "com.apple.mgmt.synthetic-release",
	})
	if err != nil {
		t.Fatal(err)
	}
	idempotencyDigest, requestFingerprint := enrolmentlife.ReleaseDigests("owner-release-"+mode, enrolment)
	if _, err := lifecycle.Release(f.ctx, enrolmentlife.ReleaseRequest{
		IssueRequest: enrolmentlife.IssueRequest{
			OwnerUserID:        uuid.MustParse(owner.UserID),
			SessionID:          uuid.MustParse(owner.ID),
			IdempotencyDigest:  idempotencyDigest,
			RequestFingerprint: requestFingerprint,
		},
		EnrolmentID: enrolment,
	}); err != nil {
		t.Fatalf("owner release failed: %v", err)
	}

	var stillEffective, hasDeclaration, confirmedAbsent bool
	if err := pool.QueryRow(f.ctx, `SELECT transition_state='effective' OR effective_profile_id IS NOT NULL OR effective_route IS NOT NULL, profile_declaration_id IS NOT NULL, transition_state='absent' FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&stillEffective, &hasDeclaration, &confirmedAbsent); err != nil {
		t.Fatal(err)
	}
	if stillEffective || hasDeclaration || confirmedAbsent {
		t.Fatalf("owner release must clear stale delivery without confirming absence: effective=%v hasDeclaration=%v absent=%v", stillEffective, hasDeclaration, confirmedAbsent)
	}

	fresh, _ := issuedSignerTransport(t, f.h, f.server)
	requireSignedStatus(f.ctx, t, fresh, raceAuthenticate(ownerReleaseLayerChannel), 200)
	requireSignedStatus(f.ctx, t, fresh, raceToken(t, ownerReleaseLayerChannel, "after-owner-release"), 200)
	requireReenrolmentInventory(t, f, enrolment)

	settleLayerWorker(t, f, worker, enrolment)
	checkoutInstall(t, f, queue, enrolment, identifier, "Acknowledged")
	var restored bool
	if err := pool.QueryRow(f.ctx, `SELECT transition_state='effective' AND effective_profile_id=desired_profile_id AND generation>$2 FROM mdm_profile_assignments WHERE id=$1`, assignment, oldGeneration).Scan(&restored); err != nil || !restored {
		t.Fatalf("profile did not replay after owner release and re-enrolment: restored=%v err=%v", restored, err)
	}
}

func TestIdenticalRawProfileUploadRetriesCancelledDelivery(t *testing.T) {
	for _, mode := range []string{"cancelled-install", "acked-declarative-apply-without-effect"} {
		t.Run(mode, func(t *testing.T) { checkIdenticalRawProfileUploadRetriesNonEffective(t, mode) })
	}
}

func checkIdenticalRawProfileUploadRetriesNonEffective(t *testing.T, mode string) {
	t.Helper()
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	_, cert, enrolment := f.device(t, identicalCancelChannel)
	owner := reenrolmentOwner(t, f)
	const identifier = "com.example.identical-non-effective"
	raw := checkoutReplayProfile(t, identifier)

	if mode == "cancelled-install" {
		if _, err := pool.Exec(f.ctx, `UPDATE mdm_devices SET operating_system='macOS',os_version='14.0',platform='macos',model_family='Mac' WHERE device_channel_id=$1`, identicalCancelChannel); err != nil {
			t.Fatal(err)
		}
		validator, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		profileStore := profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
		service, err := profiles.NewService(profileStore, validator)
		if err != nil {
			t.Fatal(err)
		}
		service.SetLayerAdapter(layercompose.NewAuthoring(pool, validator, nil))
		worker := layercompose.NewWorker(pool, profileStore, nil)
		t.Cleanup(func() { _ = worker.Close() })

		if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "identical-cancel-first"); err != nil {
			t.Fatal(err)
		}
		settleLayerWorker(t, f, worker, enrolment)

		var firstCommand uuid.UUID
		if err := pool.QueryRow(f.ctx, `SELECT c.command_uuid::uuid FROM mdm_profile_assignments a JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND q.state='queued' AND c.request_type='InstallProfile'`, enrolment, identifier).Scan(&firstCommand); err != nil {
			t.Fatalf("queued install before cancel: %v", err)
		}
		if count, err := mdmcommand.NewCancellation(pool, audit.NewPostgresAppender()).Cancel(f.ctx, owner, enrolment, firstCommand); err != nil || count != 1 {
			t.Fatalf("cancel queued install: count=%d err=%v", count, err)
		}
		if err := profileStore.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
		var liveBefore int
		if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_profile_assignments a JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation JOIN mdm_enrolment_queue q ON q.id=o.queue_id WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND q.state IN ('queued','in_flight')`, enrolment, identifier).Scan(&liveBefore); err != nil || liveBefore != 0 {
			t.Fatalf("cancelled install auto-retried before upload: live=%d err=%v", liveBefore, err)
		}

		if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "identical-cancel-reupload"); err != nil {
			t.Fatal(err)
		}
		settleLayerWorker(t, f, worker, enrolment)
		if err := profileStore.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
		queue := mdmcommand.NewPostgresQueue(pool, profileStore.ObserveCommandResult).WithProfilePollGuard(profileStore.GuardQueuedCommands)
		newCommand := checkoutInstall(t, f, queue, enrolment, identifier, "Acknowledged")
		if newCommand == firstCommand.String() {
			t.Fatal("re-upload after cancel did not queue a fresh InstallProfile command")
		}
		return
	}

	service, profileStore, _, worker, engine := checkoutDeclarativeServices(t, f, identicalCancelChannel)
	enableDeclarativeWithOperatorActivation(t, f, owner, enrolment, "com.example.identical-ddm-keep")
	reportDeclarativeProfileCapabilities(t, f, engine, enrolment, identicalCancelChannel, cert)

	if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "identical-ddm-first"); err != nil {
		t.Fatal(err)
	}
	settleLayerWorker(t, f, worker, enrolment)

	var firstApply string
	if err := pool.QueryRow(f.ctx, `SELECT c.command_uuid FROM mdm_profile_assignments a JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND q.state='queued' AND c.request_type='DeclarativeManagement'`, enrolment, identifier).Scan(&firstApply); err != nil {
		t.Fatalf("queued declarative apply: %v", err)
	}
	queue := mdmcommand.NewPostgresQueue(pool, profileStore.ObserveCommandResult).WithProfilePollGuard(profileStore.GuardQueuedCommands)
	empty := []byte(`<plist version="1.0"><dict/></plist>`)
	reply, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Idle"})
	for attempts := 0; err == nil && attempts < 16 && reply.Command != nil && reply.Command.UUID != firstApply; attempts++ {
		reply, err = queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID, Raw: empty})
	}
	if err != nil || reply.Command == nil || reply.Command.UUID != firstApply {
		t.Fatalf("serve first declarative apply: %#v err=%v", reply, err)
	}
	// Mac acknowledges DeclarativeManagement without reporting the declaration active.
	if _, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: firstApply, Raw: empty}); err != nil {
		t.Fatal(err)
	}
	if err := profileStore.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	var liveBefore int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_profile_assignments a JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation JOIN mdm_enrolment_queue q ON q.id=o.queue_id WHERE a.enrolment_id=$1 AND a.profile_identifier=$2 AND q.state IN ('queued','in_flight')`, enrolment, identifier).Scan(&liveBefore); err != nil || liveBefore != 0 {
		t.Fatalf("expected no queued command before re-upload: live=%d err=%v", liveBefore, err)
	}

	if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "identical-ddm-reupload"); err != nil {
		t.Fatal(err)
	}
	settleLayerWorker(t, f, worker, enrolment)
	if err := profileStore.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	_, _, secondApply := completeDeclarativeLayerProfile(t, f, queue, engine, enrolment, identicalCancelChannel, identifier, raw, cert)
	if secondApply == firstApply {
		t.Fatal("re-upload after acknowledged-without-effect declarative apply did not queue a fresh DeclarativeManagement command")
	}
}
