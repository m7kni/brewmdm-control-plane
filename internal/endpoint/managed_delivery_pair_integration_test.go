package endpoint_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/policykeytest"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// rolloutMac is a managedMac whose MDM record and agent can agree on every
// value the correlation pass compares.
type rolloutMac struct {
	*managedMac
	agent  reusableDevice
	key    *ecdsa.PrivateKey
	device uuid.UUID
	// completion seeds this Mac's idempotency key, which one server must see once.
	completion byte
}

var rolloutMacs atomic.Uint32

func newRolloutMac(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture) *rolloutMac {
	t.Helper()
	mac := &rolloutMac{managedMac: newManagedMac(ctx, t, fixture), completion: byte(rolloutMacs.Add(1))} // #nosec G115 -- a few fixture Macs.
	mac.exec(ctx, t, `UPDATE mdm_devices SET model_identifier='Mac15,6',operating_system='macOS',os_version='15.6' WHERE device_channel_id=$1`, mac.channel)
	mac.exec(ctx, t, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac.enrolment)
	mac.agent, mac.key = mac.keyed(t, mac.capability)
	// The pass has seen the Mac before its agent enrols, as it does in service:
	// it confirms a link only on a channel it already has a row for.
	if err := mac.reader(t).Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	return mac
}

// keyed is an agent that names this Mac, with a key the test can sign with.
func (mac *rolloutMac) keyed(t *testing.T, capability string) (reusableDevice, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	agent := mac.managedMac.agent(t, "rollout-"+uuid.NewString()[:8])
	agent.input.PublicKey, agent.input.PreAuthorization = base64.RawURLEncoding.EncodeToString(public), capability
	return agent, key
}

// report stores the agent's own facts and runs the pass that compares them with
// what MDM holds for the Mac.
func (mac *rolloutMac) report(ctx context.Context, t *testing.T, serial string) {
	t.Helper()
	facts, err := json.Marshal(map[string]any{
		"operatingSystem": map[string]any{"name": "macOS", "version": "15.6"},
		"hardware":        map[string]any{"modelIdentifier": "Mac15,6", "serialNumber": serial},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(uuid.NewString()))
	mac.exec(ctx, t, `WITH observation AS (
 INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES(gen_random_uuid(),$1,clock_timestamp(),clock_timestamp(),$2,$3) RETURNING *)
 INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM observation
 ON CONFLICT (device_id) DO UPDATE SET observation_id=excluded.observation_id,collected_at=excluded.collected_at,accepted_at=excluded.accepted_at`, mac.device, digest[:], facts)
	if err := mac.reader(t).Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
}

func (mac *rolloutMac) reader(t *testing.T) *deviceread.Service {
	t.Helper()
	service, err := deviceread.NewService(mac.fixture.harness.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.example.test", UUID: uuid.NewString()}, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func (mac *rolloutMac) resolve(ctx context.Context, t *testing.T, device *uuid.UUID) {
	t.Helper()
	if _, err := mac.reader(t).ResolveCorrelation(ctx, mac.fixture.session, mac.channel, device, uuid.NewString()); err != nil {
		t.Fatalf("Owner changes the link: %v", err)
	}
}

// enrol completes the agent's enrolment. The endpoint exists; nothing has
// compared it with the Mac yet.
func (mac *rolloutMac) enrol(ctx context.Context, t *testing.T) {
	t.Helper()
	mac.device = uuid.MustParse(enrolOnClaimRoute(ctx, t, mac.fixture, newReusablePrepareService(t, mac.fixture), &mac.agent, mac.completion))
}

func (mac *rolloutMac) projection(ctx context.Context, t *testing.T) *projectionMac {
	t.Helper()
	m := &projectionMac{f: mac.fixture, key: mac.key, device: mac.device, enrol: mac.enrolment, generation: mac.generation}
	if err := mac.fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT id FROM device_keys WHERE device_id=$1 AND status='active'`, mac.device).Scan(&m.keyID); err != nil {
		t.Fatal(err)
	}
	return m
}

// requireCombinedAdmitted asks for the combined reader, which only a paired Mac gets.
func requireCombinedAdmitted(t *testing.T, m *projectionMac) {
	t.Helper()
	response := m.send(http.MethodPost, "/agent/v1/authentication/challenges", "", "", m.candidate(t, combinedCandidateSchema, combinedReaders))
	var refusal struct{ Error string }
	_ = json.Unmarshal(response.Body.Bytes(), &refusal)
	if response.Code != http.StatusOK {
		t.Fatalf("a Mac enrolled by automatic rollout asked for the combined reader = %d %q, want 200", response.Code, refusal.Error)
	}
}

// requireUnpairedReason reads the console's answer as it is served.
func requireUnpairedReason(t *testing.T, policies *policy.Service, device uuid.UUID, want string) {
	t.Helper()
	explained, err := policies.Explain(t.Context(), device.String())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(explained.TapTrust)
	if err != nil {
		t.Fatal(err)
	}
	var served struct {
		Supported         bool
		UnsupportedReason *string
	}
	if err := json.Unmarshal(raw, &served); err != nil {
		t.Fatal(err)
	}
	if served.Supported || served.UnsupportedReason == nil || *served.UnsupportedReason != want {
		got := "nothing"
		if served.UnsupportedReason != nil {
			got = *served.UnsupportedReason
		}
		t.Fatalf("Effective policy: supported=%t with reason %s, want %s", served.Supported, got, want)
	}
}

func activateOpenPolicy(t *testing.T, fixture *preauthorizedEnrollmentFixture, policies *policy.Service) {
	t.Helper()
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInputWithTerms(open, open, &[]string{}, &[]protocol.EffectivePolicyBundleV2PackageReference{}, &[]string{"example/tools"})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("rollout pair"))
	request, err := policy.NewActivationRequest(fixture.session.UserID, fixture.session.ID, 0, digest[:], digest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policies.Activate(t.Context(), request); err != nil {
		t.Fatal(err)
	}
}

// TestManagedDeliveryPairsItsMac is #244 AC1 and AC3: a Mac whose agent came by
// automatic rollout gets its trusted taps and its group's lock in signed policy
// with no Owner's confirmation, and loses them when an Owner unlinks it.
func TestManagedDeliveryPairsItsMac(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	mac := newRolloutMac(ctx, t, fixture)
	mac.enrol(ctx, t)
	mac.report(ctx, t, mac.serial)
	m := mac.projection(ctx, t)
	mountProjectionAgent(t, m)
	requireCombinedAdmitted(t, m)
	afterLoss := proveCombinedReader(t, m)
	mac.resolve(ctx, t, nil)
	afterLoss()
}

// After a change of key, a paired Mac still gets a new combined policy, signed
// with the key it holds, and the server still takes its reports on it.
func TestManagedDeliveryPairKeepsItsOldKey(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	mac := newRolloutMac(ctx, t, fixture)
	mac.enrol(ctx, t)
	mac.report(ctx, t, mac.serial)
	m := mac.projection(ctx, t)
	policies, locks := mountProjectionAgent(t, m)
	pool := fixture.harness.ApplicationPool()
	if err := httpapi.MountTapTrustReportRoutes(m.router, httpapi.TapTrustReportRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(pool), Service: policies}); err != nil {
		t.Fatal(err)
	}
	group, _, manifests := seedProjectionGroups(t, m, locks)
	activateOpenPolicy(t, fixture, policies)
	token := m.session(t, "old-key", combinedCandidateSchema, combinedReaders)
	before, _ := m.combined(t, token)

	policykeytest.Replace(ctx, t, pool)
	if change, err := locks.SetGroupLock(ctx, fixture.session, group.String(), &manifests[0].Digest, 0); err != nil || !change.Changed {
		t.Fatalf("group lock = %+v, %v", change, err)
	}
	// combined authenticates the policy with the key the Mac pinned.
	after, standing := m.combined(t, token)
	if after.EffectiveRevision <= before.EffectiveRevision || after.Payload.VersionLockAssignment == nil {
		t.Fatalf("revision %d after %d carries no lock", after.EffectiveRevision, before.EffectiveRevision)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT k.state FROM policy_effective_bundles b JOIN policy_signing_roots k ON k.epoch=b.signing_epoch WHERE b.device_id=$1 AND b.effective_revision=$2`, m.device, after.EffectiveRevision).Scan(&state); err != nil || state != "retiring" {
		t.Fatalf("the new policy is signed with a key that is %q, %v; want retiring", state, err)
	}
	m.report(t, token, tapReport(t, after, standing, protocol.TapTrustApplicationReportV2StateVerified, standing.RepairRows()), http.StatusOK, "committed")
}

// TestManagedDeliveryPairCarriesScripts is #244 AC3: the same pairing carries
// managed scripts beside the taps and the lock.
func TestManagedDeliveryPairCarriesScripts(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	mac := newRolloutMac(ctx, t, fixture)
	mac.enrol(ctx, t)
	mac.report(ctx, t, mac.serial)
	m := mac.projection(ctx, t)
	mountProjectionAgent(t, m)
	requireCombinedAdmitted(t, m)
	proveCombinedScripts(t, m)
}

// TestManagedDeliveryPairLossShowsAfterSignIn is for a Mac that already had its
// trusted taps. Its last sign-in and its last fetch still say that its agent
// reads them, but the server now refuses it, so the console must say why.
func TestManagedDeliveryPairLossShowsAfterSignIn(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	mounted := &projectionMac{f: fixture}
	policies, _ := mountProjectionAgent(t, mounted)
	activateOpenPolicy(t, fixture, policies)
	for _, item := range []struct {
		name, reason string
		change       func(*testing.T, *rolloutMac)
	}{
		{"token contested", "token-contested", func(t *testing.T, mac *rolloutMac) {
			copied, _ := mac.keyed(t, mac.capability)
			if _, err := newReusablePrepareService(t, fixture).InitiatePreauthorized(ctx, copied.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Fatalf("second key on a used token: %v", err)
			}
		}},
		{"Owner unlinked the Mac", "link-not-verified", func(t *testing.T, mac *rolloutMac) { mac.resolve(ctx, t, nil) }},
		{"Mac enrolled in MDM again", "enrolment-changed", func(t *testing.T, mac *rolloutMac) {
			mac.exec(ctx, t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, mac.channel)
		}},
	} {
		t.Run(item.name, func(t *testing.T) {
			mac := newRolloutMac(ctx, t, fixture)
			mac.enrol(ctx, t)
			mac.report(ctx, t, mac.serial)
			m := mac.projection(ctx, t)
			m.router = mounted.router
			token := m.session(t, "loss-"+mac.device.String(), combinedCandidateSchema, combinedReaders)
			m.combined(t, token)
			explained, err := policies.Explain(ctx, mac.device.String())
			if err != nil || !explained.TapTrust.Supported || !explained.TapTrust.Delivered || explained.TapTrust.UnsupportedReason != nil {
				t.Fatalf("before the loss: %+v, %v; want supported and delivered", explained.TapTrust, err)
			}
			item.change(t, mac)
			m.fetch(t, token, http.StatusUnauthorized)
			requireCombinedRefusal(t, m)
			requireUnpairedReason(t, policies, mac.device, item.reason)
			if explained, err = policies.Explain(ctx, mac.device.String()); err != nil || explained.TapTrust.Delivered || explained.TapTrust.Report != nil {
				t.Fatalf("after the loss: %+v, %v; want nothing delivered", explained.TapTrust, err)
			}
		})
	}
}

// TestManagedDeliveryPairGroupLockReader has a paired Mac whose agent reads only
// group locks. It gets its lock while it gets no trusted taps, so the reason for
// the taps must not speak for the lock.
func TestManagedDeliveryPairGroupLockReader(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	mac := newRolloutMac(ctx, t, fixture)
	mac.enrol(ctx, t)
	mac.report(ctx, t, mac.serial)
	m := mac.projection(ctx, t)
	policies, locks := mountProjectionAgent(t, m)
	activateOpenPolicy(t, fixture, policies)
	group, _, manifests := seedProjectionGroups(t, m, locks)
	if change, err := locks.SetGroupLock(ctx, fixture.session, group.String(), &manifests[0].Digest, 0); err != nil || !change.Changed {
		t.Fatalf("group lock = %+v, %v", change, err)
	}
	token := m.session(t, "group-lock-reader", deviceauthv2.ReaderCapabilityCandidateSchemaIDV8, groupProjectionReaders)
	m.projection(t, token, protocol.VersionLockProjectionAssignedV10, &manifests[0])
	requireUnpairedReason(t, policies, mac.device, "agent-not-ready")
}

// TestManagedDeliveryPairRefusesUnprovenMacs has one case for each way the
// binding could name the wrong Mac. Each pair stands first where the threat
// comes later, so a refusal cannot pass because nothing ever paired.
func TestManagedDeliveryPairRefusesUnprovenMacs(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	mounted := &projectionMac{f: fixture}
	policies, _ := mountProjectionAgent(t, mounted)
	activateOpenPolicy(t, fixture, policies)
	refused := func(t *testing.T, mac *rolloutMac, reason string) {
		t.Helper()
		m := mac.projection(ctx, t)
		m.router = mounted.router
		requireCombinedRefusal(t, m)
		requireUnpairedReason(t, policies, mac.device, reason)
	}
	paired := func(t *testing.T) *rolloutMac {
		t.Helper()
		mac := newRolloutMac(ctx, t, fixture)
		mac.enrol(ctx, t)
		mac.report(ctx, t, mac.serial)
		m := mac.projection(ctx, t)
		m.router = mounted.router
		requireCombinedAdmitted(t, m)
		return mac
	}

	for _, item := range []struct {
		name, reason string
		change       func(*testing.T, *rolloutMac)
	}{
		{"Mac enrolled in MDM again", "enrolment-changed", func(t *testing.T, mac *rolloutMac) {
			mac.exec(ctx, t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, mac.channel)
			mac.report(ctx, t, mac.serial)
		}},
		{"MDM enrolment checked out", "enrolment-changed", func(t *testing.T, mac *rolloutMac) {
			mac.exec(ctx, t, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, mac.enrolment)
		}},
		{"MDM enrolment retired", "enrolment-changed", func(t *testing.T, mac *rolloutMac) {
			mac.exec(ctx, t, `WITH receipt AS (INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
 VALUES(gen_random_uuid(),sha256(uuid_send($2)),$1,sha256('retired'::bytea),$2,$3,clock_timestamp(),1,1,1,0) RETURNING id) INSERT INTO mdm_retirement_enrolments(retirement_id,enrolment_id) SELECT id,$2 FROM receipt`, fixture.session.UserID, mac.enrolment, mac.channel)
		}},
		{"Owner unlinked the Mac", "link-not-verified", func(t *testing.T, mac *rolloutMac) { mac.resolve(ctx, t, nil) }},
		{"cloned disk reports other hardware", "link-not-verified", func(t *testing.T, mac *rolloutMac) { mac.report(ctx, t, "SERIAL-CLONE") }},
		{"second key presents the used token", "token-contested", func(t *testing.T, mac *rolloutMac) {
			copied, _ := mac.keyed(t, mac.capability)
			if _, err := newReusablePrepareService(t, fixture).InitiatePreauthorized(ctx, copied.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Fatalf("second key on a used token: %v", err)
			}
		}},
	} {
		t.Run(item.name, func(t *testing.T) {
			mac := paired(t)
			item.change(t, mac)
			refused(t, mac, item.reason)
		})
	}

	t.Run("rollout token used on other hardware", func(t *testing.T) {
		// The claim forged the Mac's serial number and hardware UUID, but the
		// agent then reports the hardware it runs on.
		mac := newRolloutMac(ctx, t, fixture)
		mac.enrol(ctx, t)
		mac.report(ctx, t, "SERIAL-FORGER")
		refused(t, mac, "link-not-verified")
	})
	t.Run("enrolment token naming a managed Mac", func(t *testing.T) {
		// Every value the agent reports matches, and an Owner even links it: the
		// token was still never sent to that Mac.
		mac := newRolloutMac(ctx, t, fixture)
		mac.agent, mac.key = mac.keyed(t, mintReusable(ctx, t, fixture, 1, 1, time.Hour)[0].Capability)
		mac.enrol(ctx, t)
		mac.report(ctx, t, mac.serial)
		refused(t, mac, "mac-not-proven")
		mac.resolve(ctx, t, &mac.device)
		mac.report(ctx, t, mac.serial)
		refused(t, mac, "mac-not-proven")
	})
	t.Run("two keys race for one token", func(t *testing.T) {
		// Both reserve the token before either proves its key. One wins, and the
		// server cannot tell which of them is the Mac.
		mac := newRolloutMac(ctx, t, fixture)
		service := newReusablePrepareService(t, fixture)
		rival, rivalKey := mac.keyed(t, mac.capability)
		racers := []*reusableDevice{&mac.agent, &rival}
		for _, racer := range racers {
			var err error
			if racer.created, err = service.InitiatePreauthorized(ctx, racer.input); err != nil || !racer.created.Created {
				t.Fatalf("reserve = %#v, %v", racer.created, err)
			}
		}
		type outcome struct {
			racer   int
			refused bool
			err     error
		}
		outcomes := make(chan outcome, len(racers))
		digests := [][]byte{racers[0].secretDigest(t), racers[1].secretDigest(t)}
		for index, racer := range racers {
			go func() {
				refused, err := racer.tryProve(ctx, fixture, digests[index])
				outcomes <- outcome{index, refused, err}
			}()
		}
		winner := -1
		for range racers {
			result := <-outcomes
			if result.err != nil {
				t.Fatalf("racer %d: %v", result.racer, result.err)
			}
			if !result.refused {
				if winner >= 0 {
					t.Fatal("both keys spent one token")
				}
				winner = result.racer
			}
		}
		if winner < 0 {
			t.Fatal("neither key spent the token")
		}
		if winner == 1 {
			mac.agent, mac.key = rival, rivalKey
		}
		mac.device = uuid.MustParse(completeOnClaimRoute(ctx, t, fixture, &mac.agent, mac.completion))
		mac.report(ctx, t, mac.serial)
		refused(t, mac, "token-contested")
	})
}
