package checkin

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/micromdm/plist"
)

func TestSignedLayerProfileTransportRecovery(t *testing.T) {
	for _, tc := range []struct {
		name         string
		initialAsset bool
		serveFirst   bool
	}{
		{"loss", true, false},
		{"gain", false, false},
		{"held-predecessor", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) { checkSignedLayerProfileTransportRecovery(t, tc.initialAsset, tc.serveFirst) })
	}
}

func checkSignedLayerProfileTransportRecovery(t *testing.T, initialAsset, serveFirst bool) {
	t.Helper()
	const channel = "fixture-ddm-transport-recovery"
	const profileIdentifier = "com.example.layer-transport"
	f := newPolicyFixture(t)
	pool := f.h.ApplicationPool()
	transport, signer, enrolment := f.device(t, channel)
	service, profileStore, _, worker, engine := checkoutDeclarativeServices(t, f, channel)
	if _, err := pool.Exec(f.ctx, `UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	f.service.WithDeclarativeEngine(engine)
	owner := reenrolmentOwner(t, f)
	enableDeclarativeWithOperatorActivation(t, f, owner, enrolment, "com.example.transport-operator")
	report := func(asset bool) {
		t.Helper()
		assets := `[]`
		if asset {
			assets = `["com.apple.asset.data"]`
		}
		body := []byte(`{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.legacy","com.apple.configuration.management.status-subscriptions"],"activations":["com.apple.activation.simple"],"assets":` + assets + `},"status-items":["device.operating-system.version"]}}},"Errors":[]}`)
		requireSignedStatus(f.ctx, t, transport, map[string]any{
			"MessageType": "DeclarativeManagement", "UDID": channel, "Endpoint": "status", "Data": body,
		}, http.StatusOK)
	}
	request := func(endpoint string) signedReply {
		return runSignedCheckin(f.ctx, transport, map[string]any{
			"MessageType": "DeclarativeManagement", "UDID": channel, "Endpoint": endpoint,
		})
	}
	read := func(endpoint string, dest any) {
		t.Helper()
		reply := request(endpoint)
		if reply.err != nil || reply.status != http.StatusOK {
			t.Fatalf("signed %s: HTTP %d, err=%v", endpoint, reply.status, reply.err)
		}
		if err := json.Unmarshal(reply.body, dest); err != nil {
			t.Fatalf("decode %s: %v", endpoint, err)
		}
	}
	report(initialAsset)
	raw := checkoutReplayProfile(t, profileIdentifier)
	if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "layer-transport-profile-upload"); err != nil {
		t.Fatal(err)
	}
	settleLayerWorker(t, f, worker, enrolment)
	queue := mdmcommand.NewPostgresQueue(pool, profileStore.ObserveCommandResult).WithProfilePollGuard(profileStore.GuardQueuedCommands)
	var assignment uuid.UUID
	var predecessorCommand string
	if serveFirst {
		if err := pool.QueryRow(f.ctx, `SELECT a.id,owned.command_uuid FROM mdm_profile_assignments a
JOIN mdm_profile_route_actions action ON action.assignment_id=a.id AND action.generation=a.generation AND action.action='declarative_apply'
JOIN mdm_profile_command_ownership owned ON owned.action_id=action.id
WHERE a.enrolment_id=$1 AND a.profile_identifier=$2`, enrolment, profileIdentifier).Scan(&assignment, &predecessorCommand); err != nil {
			t.Fatal(err)
		}
		serveDeclarativeLayerApply(t, f, queue, enrolment, predecessorCommand)
	} else {
		assignment, _, _ = completeDeclarativeLayerProfile(t, f, queue, engine, enrolment, channel, profileIdentifier, raw, signer)
	}
	config := "com.brewmdm.profile." + assignment.String()
	activation, asset := config+".activation", config+".asset"

	type state struct {
		profile, receipt               uuid.UUID
		generation, accepted, sequence int64
		applyCount, imperativeCount    int
		status                         string
	}
	snapshot := func() state {
		t.Helper()
		var s state
		if err := pool.QueryRow(f.ctx, `SELECT a.desired_profile_id,a.authority_receipt_id,a.generation,h.accepted_generation,h.latest_sequence,h.status,
 (SELECT count(*) FROM mdm_profile_route_actions WHERE assignment_id=a.id AND action='declarative_apply'),
 (SELECT count(*) FROM mdm_commands c JOIN mdm_enrolment_queue q ON q.command_id=c.id WHERE q.enrolment_id=a.enrolment_id AND c.request_type IN ('InstallProfile','RemoveProfile'))
 FROM mdm_profile_assignments a JOIN mdm_layer_device_state h USING (enrolment_id) WHERE a.id=$1`, assignment).
			Scan(&s.profile, &s.receipt, &s.generation, &s.accepted, &s.sequence, &s.status, &s.applyCount, &s.imperativeCount); err != nil {
			t.Fatal(err)
		}
		return s
	}
	manifestToken := func(items []declarative.Item, identifier string) string {
		for _, item := range items {
			if item.Identifier == identifier {
				return item.ServerToken
			}
		}
		return ""
	}
	checkTransport := func(present, useAsset bool, profile uuid.UUID) string {
		t.Helper()
		var manifest declarative.Manifest
		read("declaration-items", &manifest)
		ct := manifestToken(manifest.Declarations.Configurations, config)
		at := manifestToken(manifest.Declarations.Activations, activation)
		dt := manifestToken(manifest.Declarations.Assets, asset)
		if (ct != "") != present || (at != "") != present || (dt != "") != (present && useAsset) {
			t.Fatalf("signed manifest has configuration=%v activation=%v asset=%v, want pair=%v asset=%v", ct != "", at != "", dt != "", present, present && useAsset)
		}
		if !present || !useAsset {
			reply := request("declaration/asset/" + asset)
			if reply.err != nil || reply.status != http.StatusNotFound {
				t.Fatalf("signed retired asset: HTTP %d, err=%v", reply.status, reply.err)
			}
		}
		if !present {
			return ""
		}
		var cfg, act, data struct {
			ServerToken string
			Payload     struct {
				ProfileURL, ProfileAssetReference string
				StandardConfigurations            []string
				Reference                         struct{ DataURL string }
			}
		}
		read("declaration/configuration/"+config, &cfg)
		read("declaration/activation/"+activation, &act)
		if cfg.ServerToken != ct || act.ServerToken != at || !slices.Equal(act.Payload.StandardConfigurations, []string{config}) {
			t.Fatal("signed activation and configuration leaves do not match the manifest pair")
		}
		url := checkoutDeclarativeOrigin + "/mdm/v1/profiles/" + profile.String()
		if useAsset {
			read("declaration/asset/"+asset, &data)
			if cfg.Payload.ProfileURL != "" || cfg.Payload.ProfileAssetReference != asset || data.ServerToken != dt || data.Payload.Reference.DataURL != url {
				t.Fatal("signed asset chain does not reference the original profile download")
			}
		} else if cfg.Payload.ProfileAssetReference != "" || cfg.Payload.ProfileURL != url {
			t.Fatal("signed legacy configuration does not use the original profile URL")
		}
		return ct
	}

	before := snapshot()
	oldToken := checkTransport(true, initialAsset, before.profile)
	report(!initialAsset)
	checkTransport(!initialAsset, false, before.profile)
	if err := profileStore.Reconcile(f.ctx); err != nil {
		t.Fatal(err)
	}
	var dirty bool
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_layer_triggers WHERE enrolment_id=$1 AND kind='route')`, enrolment).Scan(&dirty); err != nil || !dirty || snapshot() != before {
		t.Fatalf("reconciler must trigger route evaluation without replacing the layer receipt: dirty=%v err=%v", dirty, err)
	}
	settleLayerWorker(t, f, worker, enrolment)
	after := snapshot()
	if after.status != "selected" || after.accepted != before.accepted+1 || after.generation != before.generation+1 {
		t.Fatalf("signed transport change did not select a fresh layer/profile generation: status=%s layer=%d->%d profile=%d->%d", after.status, before.accepted, after.accepted, before.generation, after.generation)
	}
	if serveFirst {
		if after.applyCount != before.applyCount || checkTransport(true, false, before.profile) != oldToken {
			t.Fatal("replacement published before its served predecessor was observed")
		}
		var held bool
		if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments a JOIN mdm_profile_command_ownership o ON o.queue_id=a.blocking_predecessor_queue_id WHERE a.id=$1 AND o.command_uuid=$2)`, assignment, predecessorCommand).Scan(&held); err != nil || !held {
			t.Fatalf("exact predecessor was not held: %v", err)
		}
		if err := profileStore.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
		settleLayerWorker(t, f, worker, enrolment)
		repeat := snapshot()
		if repeat.accepted != after.accepted || repeat.generation != after.generation || repeat.receipt != after.receipt || repeat.applyCount != after.applyCount {
			t.Fatal("held predecessor caused a duplicate generation or apply")
		}
		probe, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: predecessorCommand, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
		if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
			t.Fatalf("served predecessor requires a ProfileList witness: %#v err=%v", probe, err)
		}
		if checkTransport(true, false, before.profile) != oldToken {
			t.Fatal("predecessor ACK alone replaced transport")
		}
		absent, err := plist.Marshal(map[string]any{"ProfileList": []any{}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := queue.ReportAndNext(f.ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: absent}); err != nil {
			t.Fatal(err)
		}
		released := snapshot()
		if released.accepted != after.accepted || released.generation != after.generation || released.receipt != after.receipt || released.applyCount != before.applyCount+1 || released.imperativeCount != before.imperativeCount {
			t.Fatal("qualified observation did not release exactly one declarative apply in the held generation")
		}
		if checkTransport(true, true, before.profile) == oldToken {
			t.Fatal("released transport reused the previous configuration token")
		}
		return
	}
	if after.profile != before.profile || after.receipt == before.receipt || after.applyCount != before.applyCount+1 || after.imperativeCount != before.imperativeCount {
		t.Fatal("transport recovery changed profile bytes, lacked fresh apply authority, or queued imperative work")
	}
	if token := checkTransport(true, !initialAsset, before.profile); token == oldToken {
		t.Fatal("transport recovery reused the previous configuration token")
	}
	completeDeclarativeLayerProfile(t, f, queue, engine, enrolment, channel, profileIdentifier, raw, signer)

	// Force another evaluation with exactly the same support and winners.
	report(!initialAsset)
	if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('route',$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	settleLayerWorker(t, f, worker, enrolment)
	same := snapshot()
	if same.status != "unchanged" || same.sequence <= after.sequence {
		t.Fatalf("repeat capability report did not settle as a no-op: status=%s", same.status)
	}
	same.status, same.sequence = after.status, after.sequence
	if same != after {
		t.Fatal("unchanged transport allocated a receipt, generation or apply")
	}
}
