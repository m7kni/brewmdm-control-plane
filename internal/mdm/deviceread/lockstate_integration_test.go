package deviceread

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type lockDeviceSeed struct {
	platform, family, system, version string
	appleSilicon                      *bool
	supervised                        *bool
	enabled, checkedOut               bool
	facts                             map[string]string // request type + path -> JSON value
}

// TestDeviceDetailExposesLockStates drives the owner device read over stored
// rows and checks the JSON an owner receives, including that the two locks are
// reported independently.
func TestDeviceDetailExposesLockStates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, session := seedDeviceReadSession(ctx, t, h)
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	service, err := NewService(h.ApplicationPool(), ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	yes, no := lockBool(true), lockBool(false)
	const (
		recoveryFact   = "SecurityInfo|SecurityInfo/SecurityInfo/IsRecoveryLockEnabled"
		activationFact = "DeviceInformation|DeviceInformation/QueryResponses/IsActivationLockEnabled"
	)
	cases := []struct {
		name                         string
		seed                         lockDeviceSeed
		recovery, activation, bypass lockWant
		recoveryEnabled, activeState *bool
	}{
		{
			name: "apple silicon supervised reports its own recovery lock",
			seed: lockDeviceSeed{platform: "macos", family: "Mac", system: "macOS", version: "27.0", appleSilicon: yes, supervised: yes, enabled: true,
				facts: map[string]string{recoveryFact: "false"}},
			recovery: lockWant{LockSupported, ""}, activation: lockWant{LockSupported, ""}, bypass: lockWant{LockSupported, ""}, recoveryEnabled: no,
		},
		{
			name: "iPhone reports activation lock only",
			seed: lockDeviceSeed{platform: "ios", family: "iPhone", system: "iOS", version: "26.0", supervised: yes, enabled: true,
				facts: map[string]string{activationFact: "true"}},
			recovery: lockWant{LockNotApplicable, LockReasonNotAMac}, activation: lockWant{LockSupported, ""}, bypass: lockWant{LockSupported, ""}, activeState: yes,
		},
		{
			name: "unsupervised iPhone that reports an Activation Lock is still shown as locked",
			seed: lockDeviceSeed{platform: "ios", family: "iPhone", system: "iOS", version: "26.0", supervised: no, enabled: true,
				facts: map[string]string{activationFact: "true"}},
			recovery: lockWant{LockNotApplicable, LockReasonNotAMac}, activation: lockWant{LockSupported, ""}, bypass: lockWant{LockUnsupported, LockReasonSupervisionRequired}, activeState: yes,
		},
		{
			name:     "intel mac profile enrolled",
			seed:     lockDeviceSeed{platform: "macos", family: "Mac", system: "macOS", version: "14.5", appleSilicon: no, supervised: no, enabled: true},
			recovery: lockWant{LockNotApplicable, LockReasonIntelMac}, activation: lockWant{LockUnknown, LockReasonActivationHardware}, bypass: lockWant{LockUnsupported, LockReasonSupervisionRequired},
		},
		{
			name: "apple silicon mac activation fact does not light recovery lock",
			seed: lockDeviceSeed{platform: "macos", family: "Mac", system: "macOS", version: "26.2", appleSilicon: yes, supervised: yes, enabled: true,
				facts: map[string]string{activationFact: "true"}},
			recovery: lockWant{LockSupported, ""}, activation: lockWant{LockSupported, ""}, bypass: lockWant{LockSupported, ""}, activeState: yes,
		},
		{
			name: "checked out enrolment still shows what the device reported",
			seed: lockDeviceSeed{platform: "macos", family: "Mac", system: "macOS", version: "27.0", appleSilicon: yes, supervised: yes, enabled: true, checkedOut: true,
				facts: map[string]string{activationFact: "true"}},
			recovery: lockWant{LockUnknown, LockReasonNoActiveEnrolment}, activation: lockWant{LockUnknown, LockReasonNoActiveEnrolment}, bypass: lockWant{LockUnknown, LockReasonNoActiveEnrolment}, activeState: yes,
		},
		{
			name:     "device not yet classified",
			seed:     lockDeviceSeed{enabled: true},
			recovery: lockWant{LockUnknown, LockReasonPlatformUnknown}, activation: lockWant{LockUnknown, LockReasonPlatformUnknown}, bypass: lockWant{LockUnknown, LockReasonPlatformUnknown},
		},
		{
			name: "apple silicon not reported keeps the recovery lock report",
			seed: lockDeviceSeed{platform: "macos", family: "Mac", system: "macOS", version: "27.0", supervised: yes, enabled: true,
				facts: map[string]string{recoveryFact: "true"}},
			recovery: lockWant{LockUnknown, LockReasonHardwareUnknown}, activation: lockWant{LockUnknown, LockReasonHardwareUnknown}, bypass: lockWant{LockUnknown, LockReasonHardwareUnknown}, recoveryEnabled: yes,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := seedLockDevice(ctx, t, h, actor, tc.seed)
			device, err := service.Device(ctx, browser, endpoint.String())
			if err != nil {
				t.Fatal(err)
			}
			if device.MDM.LockState == nil {
				t.Fatal("device detail omitted the lock state")
			}
			assertLockReport(t, "recovery lock", device.MDM.LockState.RecoveryLock, tc.recovery)
			assertLockReport(t, "activation lock", device.MDM.LockState.ActivationLock.LockReport, tc.activation)
			assertLockVerdict(t, "bypass escrow", device.MDM.LockState.ActivationLock.BypassEscrow, tc.bypass)
			assertLockEnabled(t, "recovery lock", device.MDM.LockState.RecoveryLock, tc.recoveryEnabled)
			assertLockEnabled(t, "activation lock", device.MDM.LockState.ActivationLock.LockReport, tc.activeState)
			encoded, err := json.Marshal(device)
			if err != nil {
				t.Fatal(err)
			}
			var decoded struct {
				MDM struct {
					LockState map[string]json.RawMessage `json:"lockState"`
				} `json:"mdm"`
			}
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"recoveryLock", "activationLock", "evidence"} {
				if _, ok := decoded.MDM.LockState[key]; !ok {
					t.Fatalf("device JSON lockState lacks %q", key)
				}
			}
		})
	}
}

func assertLockEnabled(t *testing.T, label string, report LockReport, want *bool) {
	t.Helper()
	switch {
	case want == nil && report.Enabled != nil:
		t.Fatalf("%s enabled = %v, want not reported", label, *report.Enabled)
	case want != nil && (report.Enabled == nil || *report.Enabled != *want || report.ObservedAt == nil):
		t.Fatalf("%s enabled = %v, want %v with an observation time", label, report.Enabled, *want)
	}
}

// seedLockDevice stores one correlated agent endpoint and MDM device channel.
// The lock read needs the correlation, so every device gets one, iPhones
// included. The endpoint is always a Mac's, because the schema requires a
// platform. The lock states come from the MDM device alone.
func seedLockDevice(ctx context.Context, t *testing.T, h *testdb.Harness, owner uuid.UUID, seed lockDeviceSeed) uuid.UUID {
	t.Helper()
	pool := h.ApplicationPool()
	endpoint, enrolment, command := uuid.New(), uuid.New(), uuid.New()
	channel := "lock-state-" + endpoint.String()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES ($1,$3,'test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner, channel); err != nil {
		t.Fatal(err)
	}
	if seed.platform == "" {
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES ($1)`, channel); err != nil {
			t.Fatal(err)
		}
	} else if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,apple_silicon,authentication_generation) VALUES ($1,$2,$3,$4,$5,$6,gen_random_uuid())`,
		channel, seed.system, seed.version, seed.platform, seed.family, seed.appleSilicon); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',$3,$4,$5,'topic','magic','aa',1)`,
		enrolment, channel, seed.enabled, seed.checkedOut, seed.supervised); err != nil {
		t.Fatal(err)
	}
	if len(seed.facts) > 0 {
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,$2,'DeviceInformation',$3,clock_timestamp()+interval '1 hour')`, command, command.String(), []byte("payload")); err != nil {
			t.Fatal(err)
		}
	}
	for key, value := range seed.facts {
		requestType, path := splitLockFactKey(t, key)
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES ($1,$2,$3,$4,$5::jsonb,clock_timestamp())`, enrolment, command, requestType, path, value); err != nil {
			t.Fatal(err)
		}
	}
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES ($1,$2,$3,'high','high',$4::jsonb,$5,clock_timestamp())`, uuid.New(), channel, endpoint, string(evidence), digest[:]); err != nil {
		t.Fatal(err)
	}
	return endpoint
}

func splitLockFactKey(t *testing.T, key string) (string, string) {
	t.Helper()
	for index := 0; index < len(key); index++ {
		if key[index] == '|' {
			return key[:index], key[index+1:]
		}
	}
	t.Fatalf("malformed fact key %q", key)
	return "", ""
}

// The lock read model picks the device-channel enrolment of a device. The schema
// allows exactly one (normalised_id must equal the channel id and is unique), so
// there is never a choice between two inactive enrolments; the ORDER BY in
// readLockState is a defence only, and this test pins the premise it rests on.
func TestOnlyOneDeviceChannelEnrolmentCanExistPerChannel(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	actor, _ := seedDeviceReadSession(ctx, t, h)
	endpoint := seedLockDevice(ctx, t, h, actor, lockDeviceSeed{platform: "macos", family: "Mac", system: "macOS", version: "27.0", appleSilicon: lockBool(true), enabled: true, checkedOut: true})
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_agent_device_correlations WHERE agent_device_id = $1`, endpoint).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []struct{ id, kind string }{{channel, "device"}, {channel + "-second", "device"}, {channel, "user-enrollment-device"}} {
		_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES ($1,$2,$3,$4)`, uuid.New(), extra.id, channel, extra.kind)
		if err == nil {
			t.Fatalf("a second device-channel enrolment (%s, %s) was accepted", extra.id, extra.kind)
		}
	}
	state, err := func() (LockState, error) {
		var out LockState
		err := pgxBeginReadOnly(ctx, h, func(tx pgx.Tx) error {
			var readErr error
			out, readErr = readLockState(ctx, tx, channel)
			return readErr
		})
		return out, err
	}()
	if err != nil || state.RecoveryLock.Reason == nil || *state.RecoveryLock.Reason != LockReasonNoActiveEnrolment {
		t.Fatalf("inactive device channel lock state = %+v, %v", state, err)
	}
}

func pgxBeginReadOnly(ctx context.Context, h *testdb.Harness, action func(pgx.Tx) error) error {
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return action(tx)
}
