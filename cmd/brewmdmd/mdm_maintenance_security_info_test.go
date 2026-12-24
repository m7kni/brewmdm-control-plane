package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

func TestMDMMaintenanceIOSSecurityInfoReachesPasscodePosture(t *testing.T) {
	ctx := context.Background()
	pool := startLedgerSchemaHarness(t).ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}

	security := mdmschema.AppleAccessRightBits["AllowQuerySecurity"]
	other := mdmschema.AppleAccessRightBits["AllowQueryDeviceInformation"]
	seed := func(platform, family, kind string, enabled, checkedOut, supervised bool, rights *int64) uuid.UUID {
		t.Helper()
		id := uuid.New()
		channel, normalised := "security-info-"+id.String(), "security-info-"+id.String()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version,authentication_generation)
 VALUES ($1,$2,$3,'26.1',gen_random_uuid())`, channel, platform, family)
		var user *string
		if kind == "user" {
			userID := "user-" + id.String()
			user, normalised = &userID, channel+":"+userID
			exec(`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES ($1,$2)`, userID, channel)
		}
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,checked_out,supervised,topic,push_magic,token_hex,token_update_tally,access_rights)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,CASE WHEN $6 THEN 'com.example.test' END,CASE WHEN $6 THEN 'magic' END,CASE WHEN $6 THEN 'aa' END,CASE WHEN $6 THEN 1 ELSE 0 END,'["AllowQuerySecurity"]')`,
			id, normalised, channel, user, kind, enabled, checkedOut, supervised)
		if rights != nil {
			exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES ($1,$2)`, id, *rights)
		}
		return id
	}
	phone := seed("ios", "iPhone", "device", true, false, false, &security)
	pad := seed("ios", "iPad", "device", true, false, true, &security)
	seed("ios", "iPhone", "device", true, false, false, nil) // Legacy hint alone cannot grant rights.
	seed("ios", "iPhone", "device", true, false, false, &other)
	seed("ios", "iPhone", "user-enrollment-device", true, false, false, &security)
	seed("ios", "iPad", "user", true, false, false, &security)
	seed("ios", "iPhone", "device", false, false, false, &security)
	seed("ios", "iPhone", "device", true, true, false, &security)
	seed("macos", "Mac", "device", true, false, true, &security)

	user, session := uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES ($1,'operator','active')`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
 VALUES ($1,$2,'general',sha256($3),sha256($4),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`,
		session, user, []byte(session.String()), []byte(user.String()))
	testdb.SignIn(ctx, t, pool, session)
	reader := auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	postureService, err := posture.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	passcode := func(id uuid.UUID, ruleID string) posture.RuleResult {
		t.Helper()
		view, err := postureService.Device(ctx, reader, id.String())
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range view.Device.Verdict.Rules {
			if rule.RuleID == ruleID {
				return rule
			}
		}
		t.Fatalf("passcode rule %q missing", ruleID)
		return posture.RuleResult{}
	}
	if initial := passcode(phone, "passcode-required"); initial.Reason != posture.ReasonFactMissing || len(initial.Evidence) != 0 {
		t.Fatalf("before any command: passcode-required = %+v", initial)
	}

	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{FileVaultEscrowEnabled: true}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Isolate the SecurityInfo producer from the Activation Lock sweep.
	service.(*periodicMDMMaintenanceRunner).activationLockDisabled = true
	runner := service.(*periodicMDMMaintenanceRunner)
	sweep := func() {
		t.Helper()
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	type scheduled struct {
		Enrolment uuid.UUID `db:"enrolment_id"`
		Command   string    `db:"command_uuid"`
		State     string    `db:"state"`
	}
	queued := func() map[uuid.UUID]scheduled {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT q.enrolment_id,c.command_uuid,q.state FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.request_type='SecurityInfo'`)
		if err != nil {
			t.Fatal(err)
		}
		commands, err := pgx.CollectRows(rows, pgx.RowToStructByName[scheduled])
		if err != nil {
			t.Fatal(err)
		}
		if len(commands) != 2 {
			t.Fatalf("maintenance queued %d SecurityInfo commands, want one each for the eligible iPhone and iPad", len(commands))
		}
		byEnrolment := make(map[uuid.UUID]scheduled, len(commands))
		for _, command := range commands {
			byEnrolment[command.Enrolment] = command
		}
		if byEnrolment[phone].Command == "" || byEnrolment[pad].Command == "" {
			t.Fatal("SecurityInfo commands were not addressed to both eligible device enrolments")
		}
		return byEnrolment
	}
	sweep()
	first := queued()
	for _, command := range first {
		if command.State != "queued" {
			t.Fatalf("new SecurityInfo command has state %q", command.State)
		}
	}
	sweep() // Neither of the queued commands has been delivered yet.
	if again := queued(); again[phone] != first[phone] || again[pad] != first[pad] {
		t.Fatal("repeat tick changed the queued SecurityInfo work")
	}

	// Connect uses a separate queue with an enabled FileVault collaborator.
	// Use that collaborator path, not maintenance's write-only queue wiring.
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ingestor, err := filevault.NewIngestService(manager, true)
	if err != nil {
		t.Fatal(err)
	}
	connect := mdmcommand.NewPostgresQueue(pool).WithFileVaultIngestor(ingestor).WithRequireIssuedIdentity(true)
	reply, err := connect.ReportAndNext(ctx, phone, mdmcommand.Result{Status: "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		CommandUUID string `plist:"CommandUUID"`
		Command     struct {
			RequestType string `plist:"RequestType"`
		} `plist:"Command"`
	}
	if err := plist.Unmarshal(reply.Body, &wire); err != nil || wire.CommandUUID != first[phone].Command || wire.Command.RequestType != "SecurityInfo" {
		t.Fatalf("device poll delivered %+v, decode error = %v", wire, err)
	}
	sweep()
	if again := queued(); again[phone].Command != wire.CommandUUID || again[phone].State != "in_flight" {
		t.Fatalf("repeat tick while in flight: %+v", again[phone])
	}

	raw, err := plist.Marshal(map[string]any{
		"Status": "Acknowledged", "CommandUUID": wire.CommandUUID,
		"SecurityInfo": map[string]any{"PasscodePresent": true, "PasscodeCompliant": false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connect.ReportAndNext(ctx, phone, mdmcommand.Result{Status: "Acknowledged", CommandUUID: wire.CommandUUID, Raw: raw}); err != nil {
		t.Fatal(err)
	}
	var custody bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_prk_escrow)
 OR EXISTS(SELECT 1 FROM mdm_filevault_status)
 OR EXISTS(SELECT 1 FROM audit_events WHERE event_type LIKE 'mdm.filevault.%')`).Scan(&custody); err != nil {
		t.Fatal(err)
	}
	if custody {
		t.Fatal("ordinary iOS acknowledgement created FileVault custody state or audit")
	}
	for _, want := range []struct {
		rule     string
		state    posture.RuleState
		reason   posture.Reason
		observed bool
	}{
		{"passcode-required", posture.RuleCompliant, posture.ReasonSatisfied, true},
		{"passcode-compliance", posture.RuleNonCompliant, posture.ReasonValueMismatch, false},
	} {
		got := passcode(phone, want.rule)
		if got.State != want.state || got.Reason != want.reason || len(got.Evidence) != 1 || got.Evidence[0].Source != posture.SourceSecurityInfo || got.Evidence[0].Observed == nil || *got.Evidence[0].Observed != want.observed {
			t.Errorf("after scheduled acknowledgement: %s = %+v, want %+v with only SecurityInfo evidence", want.rule, got, want)
		}
	}
	sweep() // Terminal does not mean immediately due again.
	if again := queued(); again[phone].Command != wire.CommandUUID || again[phone].State != "acknowledged" || again[pad] != first[pad] {
		t.Fatalf("repeat tick after acknowledgement: phone=%+v, tablet=%+v", again[phone], again[pad])
	}
}

func TestMDMMaintenanceIOSSecurityInfoRespectsInventoryBatch(t *testing.T) {
	ctx := context.Background()
	pool := startLedgerSchemaHarness(t).ApplicationPool()
	limits, err := inventory.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	batch := limits.InstalledApplicationsSweepBatch
	if _, err := pool.Exec(ctx, `WITH devices AS (
 INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version,authentication_generation)
 SELECT 'security-batch-'||n,'ios','iPhone','26.1',gen_random_uuid() FROM generate_series(1,$1::integer) n
 RETURNING device_channel_id
 ), enrolments AS (
 INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
 SELECT gen_random_uuid(),device_channel_id,device_channel_id,'device',true,'com.example.test','magic','aa',1 FROM devices
 RETURNING id
 ) INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) SELECT id,$2 FROM enrolments`, batch+1, mdmschema.AppleAccessRightBits["AllowQuerySecurity"]); err != nil {
		t.Fatal(err)
	}
	runtime, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := runtime.(*periodicMDMMaintenanceRunner)
	runner.activationLockDisabled = true
	for _, want := range []int{batch, batch + 1} {
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
		var count, distinctEnrolments int
		if err := pool.QueryRow(ctx, `SELECT count(*),count(DISTINCT q.enrolment_id) FROM mdm_enrolment_queue q
 JOIN mdm_commands c ON c.id=q.command_id WHERE c.request_type='SecurityInfo'`).Scan(&count, &distinctEnrolments); err != nil {
			t.Fatal(err)
		}
		if count != want || distinctEnrolments != want {
			t.Fatalf("SecurityInfo work across ticks: %d commands for %d enrolments, want %d of each", count, distinctEnrolments, want)
		}
	}
}
