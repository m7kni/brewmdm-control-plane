package endpoint_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// managedMac is an MDM-enrolled Mac in a group with automatic agent rollout on,
// with a delivery whose token has been sent.
type managedMac struct {
	fixture                       *preauthorizedEnrollmentFixture
	channel                       string
	enrolment, generation, source uuid.UUID
	target, delivery, token       uuid.UUID
	capability                    string
	serial                        string
}

func (mac *managedMac) exec(ctx context.Context, t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := mac.fixture.harness.MigrationPool().Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

func newManagedMac(ctx context.Context, t *testing.T, fixture *preauthorizedEnrollmentFixture) *managedMac {
	t.Helper()
	mac := &managedMac{fixture: fixture, enrolment: uuid.New(), generation: uuid.New(), channel: strings.ToUpper(uuid.NewString()), serial: "SERIAL-" + uuid.NewString()}
	mac.source, mac.target = preauthorizedEnrollmentFixtureGroup(ctx, t, fixture), preauthorizedEnrollmentFixtureGroup(ctx, t, fixture)
	mac.exec(ctx, t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation,serial_number) VALUES($1,'macos','Mac',$2,$3)`, mac.channel, mac.generation, mac.serial)
	mac.exec(ctx, t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally,supervised) VALUES($1,$2,$2,'device',true,'topic','magic','00',1,true)`, mac.enrolment, mac.channel)
	mac.exec(ctx, t, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, mac.source, mac.enrolment)
	mac.exec(ctx, t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,jsonb_build_array(true,$2::text),1,$3,$4,clock_timestamp())`,
		runtimesettings.AgentRolloutKey(mac.source), mac.target.String(), fixture.session.UserID, fixture.session.ID)
	mac.deliver(ctx, t, 1)
	return mac
}

// agent is an agent on this Mac, holding its newest token.
func (mac *managedMac) agent(t *testing.T, name string) reusableDevice {
	t.Helper()
	device := newReusableDevice(t, name, mac.capability)
	device.input.SerialNumber, device.input.HardwareUUID = mac.serial, strings.ToLower(mac.channel)
	return device
}

// deliver records a sent delivery and mints its token.
func (mac *managedMac) deliver(ctx context.Context, t *testing.T, attempt int) {
	t.Helper()
	mac.delivery = uuid.New()
	mac.exec(ctx, t, `INSERT INTO mdm_agent_rollout_deliveries(id,enrolment_id,authentication_generation,source_group_id,policy_revision,target_group_id,attempt,install_command_id,state,created_at,delivered_at)
 SELECT $1,$2,$3,$4,1,$5,$6,gen_random_uuid(),'delivered',moment,moment FROM (SELECT clock_timestamp() AS moment) AS taken`, mac.delivery, mac.enrolment, mac.generation, mac.source, mac.target, attempt)
	mac.mint(ctx, t)
}

func (mac *managedMac) mint(ctx context.Context, t *testing.T) {
	t.Helper()
	mac.token = uuid.New()
	secret := bytes.Repeat(mac.token[:], 2)
	mac.capability = base64.RawURLEncoding.EncodeToString(secret)
	mac.exec(ctx, t, `INSERT INTO preauthorized_enrollment_authorizations(id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,minted_by_user_id,managed_delivery_id,maximum_uses,endpoint_update_variant,target_group_id,expires_at,created_at)
 SELECT $1,gen_random_uuid(),instance_id,7,$2,$3,$4,1,'test',$5,clock_timestamp()+interval '1 hour',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`,
		mac.token, endpoint.PreauthorizedEnrollmentLookupMAC(mac.fixture.lookupKey, 7, secret), mac.fixture.session.UserID, mac.delivery, mac.target)
}

func (mac *managedMac) wantDelivery(ctx context.Context, t *testing.T, state, reason string) {
	t.Helper()
	var gotState, gotReason string
	if err := mac.fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT state,COALESCE(close_reason,'') FROM mdm_agent_rollout_deliveries WHERE id=$1`, mac.delivery).Scan(&gotState, &gotReason); err != nil {
		t.Fatal(err)
	}
	if gotState != state || gotReason != reason {
		t.Fatalf("delivery = %s %s, want %s %s", gotState, gotReason, state, reason)
	}
}

func (mac *managedMac) turnOff(ctx context.Context, t *testing.T) {
	mac.exec(ctx, t, `UPDATE runtime_settings SET value='[false,null]',revision=revision+1 WHERE key=$1`, runtimesettings.AgentRolloutKey(mac.source))
}

// TestManagedDeliveryTokenEnrolsAndLinksItsMac is #4139 AC2, AC3 and AC7: the
// token enrols one agent with no approval, links it to the Mac it was sent to,
// and an enrolled Mac is not enrolled again.
func TestManagedDeliveryTokenEnrolsAndLinksItsMac(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service := newReusablePrepareService(t, fixture)
	mac := newManagedMac(ctx, t, fixture)
	first := mac.agent(t, "managed-mac")
	device := enrolOnClaimRoute(ctx, t, fixture, service, &first, 0x71)
	mac.wantDelivery(ctx, t, "enrolled", "")

	var linked, placed, audited int
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_correlation_resolutions link JOIN mdm_agent_rollout_deliveries delivery ON delivery.id=link.managed_delivery_id
  WHERE delivery.id=$1 AND delivery.endpoint_id::text=$2 AND link.agent_device_id=delivery.endpoint_id AND link.device_channel_id=$3 AND link.resolution='bind' AND link.actor_user_id::text=$4),
 (SELECT count(*) FROM device_group_memberships member JOIN device_groups target ON target.id=member.group_id AND target.current_revision=member.revision WHERE target.id=$5 AND member.endpoint_id::text=$2),
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.agent-rollout.delivery-settled' AND subject_id=$6 AND data->>'outcome'='enrolled')`,
		mac.delivery, device, mac.channel, fixture.session.UserID, mac.target, mac.enrolment).Scan(&linked, &placed, &audited); err != nil {
		t.Fatal(err)
	}
	if linked != 1 || placed != 1 || audited != 1 {
		t.Fatalf("links=%d placements=%d audits=%d, want one of each", linked, placed, audited)
	}

	// The first correlation pass may follow both enrolment and first inventory.
	mac.exec(ctx, t, `UPDATE mdm_devices SET model_identifier='Mac1',operating_system='macOS',os_version='15.0' WHERE device_channel_id=$1`, mac.channel)
	mac.exec(ctx, t, `WITH obs AS (INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)
 VALUES(gen_random_uuid(),$1,now(),now(),sha256('first report'),jsonb_build_object('hardware',jsonb_build_object('serialNumber',$2::text,'modelIdentifier','Mac1'),'operatingSystem',jsonb_build_object('name','macOS','version','15.0')))
 RETURNING *) INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM obs`, device, mac.serial)
	links, err := deviceread.NewService(fixture.harness.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := links.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var link string
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT status FROM mdm_agent_device_correlations WHERE device_channel_id=$1 AND agent_device_id=$2`, mac.channel, device).Scan(&link); err != nil || link != "verified" {
		t.Fatalf("automatic enrolment link = %s, %v", link, err)
	}

	// A copy of the token used on another device is refused and shown.
	if _, err := service.InitiatePreauthorized(ctx, mac.agent(t, "copied-token").input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("second device on a used token: %v", err)
	}
	var contested bool
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT contested_at IS NOT NULL FROM mdm_agent_rollout_deliveries WHERE id=$1`, mac.delivery).Scan(&contested); err != nil || !contested {
		t.Fatalf("contested = %t, %v", contested, err)
	}

	mac.deliver(ctx, t, 2)
	if _, err := service.InitiatePreauthorized(ctx, mac.agent(t, "second-agent").input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("second agent on an enrolled Mac: %v", err)
	}
	mac.wantDelivery(ctx, t, "closed", "already-enrolled")
}

// TestManagedDeliveryTokenFollowsItsMac is #4139 AC4: a Mac that stopped
// qualifying after the token was sent cannot use it, and the reason is kept.
func TestManagedDeliveryTokenFollowsItsMac(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service := newReusablePrepareService(t, fixture)
	for _, item := range []struct {
		name          string
		change        func(*testing.T, *managedMac)
		state, reason string
	}{
		{"setting off", func(t *testing.T, mac *managedMac) { mac.turnOff(ctx, t) }, "closed", "policy-off"},
		{"setting saved again", func(t *testing.T, mac *managedMac) {
			mac.exec(ctx, t, `UPDATE runtime_settings SET revision=revision+1 WHERE key=$1`, runtimesettings.AgentRolloutKey(mac.source))
		}, "closed", "policy-changed"},
		{"Mac left the group", func(t *testing.T, mac *managedMac) {
			mac.exec(ctx, t, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) SELECT id,2,name,sha256('empty'),created_by_user_id,clock_timestamp(),1 FROM device_groups WHERE id=$1`, mac.source)
			mac.exec(ctx, t, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, mac.source)
			mac.exec(ctx, t, `UPDATE device_groups SET current_revision=2 WHERE id=$1`, mac.source)
		}, "closed", "left-group"},
		{"Mac checked out", func(t *testing.T, mac *managedMac) {
			mac.exec(ctx, t, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, mac.enrolment)
		}, "closed", "enrolment-ended"},
		{"Mac enrolled again", func(t *testing.T, mac *managedMac) {
			mac.exec(ctx, t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, mac.channel)
		}, "closed", "generation-rotated"},
		{"newer token sent", func(t *testing.T, mac *managedMac) {
			old := mac.capability
			mac.mint(ctx, t)
			mac.capability = old
		}, "delivered", ""},
	} {
		t.Run(item.name, func(t *testing.T) {
			mac := newManagedMac(ctx, t, fixture)
			item.change(t, mac)
			if _, err := service.InitiatePreauthorized(ctx, mac.agent(t, "refused-mac").input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Fatalf("initiate = %v, want forbidden", err)
			}
			mac.wantDelivery(ctx, t, item.state, item.reason)
		})
	}

	// The same check runs when the agent proves its key.
	mac := newManagedMac(ctx, t, fixture)
	proving := mac.agent(t, "proving-mac")
	var err error
	if proving.created, err = service.InitiatePreauthorized(ctx, proving.input); err != nil || !proving.created.Created {
		t.Fatalf("initiate = %#v, %v", proving.created, err)
	}
	mac.turnOff(ctx, t)
	if !proving.prove(ctx, t, fixture) {
		t.Fatal("a proof after the setting went off was accepted")
	}
	mac.wantDelivery(ctx, t, "closed", "policy-off")
}

// TestManagedDeliveryCompletionChecksTheMacAndItsGroup refuses the last step
// after the setting goes off, and into a group a secret is delivered to: nobody
// chose which Mac a delivery enrols, so it must not widen who gets a secret.
func TestManagedDeliveryCompletionChecksTheMacAndItsGroup(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service := newReusablePrepareService(t, fixture)
	for index, item := range []struct {
		name, reason string
		change       func(*testing.T, *managedMac)
	}{
		{"setting off", "policy-off", func(t *testing.T, mac *managedMac) { mac.turnOff(ctx, t) }},
		{"group with a secret", "placement-refused", func(t *testing.T, mac *managedMac) {
			secret := uuid.New()
			mac.exec(ctx, t, `INSERT INTO endpoint_secrets(id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES($1,'Rollout','ROLLOUT_SECRET',$2,clock_timestamp())`, secret, fixture.session.UserID)
			mac.exec(ctx, t, `INSERT INTO endpoint_secret_group_targets(secret_id,group_id) VALUES($1,$2)`, secret, mac.target)
		}},
	} {
		t.Run(item.name, func(t *testing.T) {
			mac := newManagedMac(ctx, t, fixture)
			candidate := mac.agent(t, "completing-mac")
			var err error
			if candidate.created, err = service.InitiatePreauthorized(ctx, candidate.input); err != nil || !candidate.created.Created {
				t.Fatalf("initiate = %#v, %v", candidate.created, err)
			}
			if candidate.prove(ctx, t, fixture) {
				t.Fatal("valid proof was refused")
			}
			policy := testEnrollmentPolicyRecorder()
			pool := fixture.harness.ApplicationPool()
			challenge, err := endpoint.NewClaimConsumptionChallengeService(pool, policy, nil).Issue(ctx, endpoint.ClaimConsumptionChallengeRequest{ClaimID: candidate.claimID(), SecretDigest: candidate.secretDigest(t), UnsignedBody: platformPrefixProposalBody()})
			if err != nil {
				t.Fatal(err)
			}
			item.change(t, mac)
			completed, err := endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy).Complete(ctx, completionRequest(candidate.claimID(), candidate.secretDigest(t), fixedDigest(byte(0x81+index))), // #nosec G115 -- two cases.
				floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
			if err == nil || completed.CredentialState == endpoint.CredentialIssued {
				t.Fatalf("complete = %s, %v; want a refusal", completed.CredentialState, err)
			}
			mac.wantDelivery(ctx, t, "closed", item.reason)
			var endpoints int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM managed_endpoints WHERE name='completing-mac'`).Scan(&endpoints); err != nil || endpoints != 0 {
				t.Fatalf("a refused completion left %d devices, %v", endpoints, err)
			}
		})
	}
}

// TestManagedDeliveryTokenNeedsTheMacsIdentity is #4139 AC4: a claim that does
// not say which Mac it comes from cannot use a token sent to one Mac. It closes
// the delivery and reserves nothing.
func TestManagedDeliveryTokenNeedsTheMacsIdentity(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	mac := newManagedMac(ctx, t, fixture)
	if _, err := newReusablePrepareService(t, fixture).InitiatePreauthorized(ctx, newReusableDevice(t, "unnamed-mac", mac.capability).input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("claim without a serial number and hardware UUID = %v, want forbidden", err)
	}
	mac.wantDelivery(ctx, t, "closed", "device-mismatch")
	mac.wantUses(ctx, t, 0)
}

// TestManagedDeliveryTokenRefusesAnotherMac is #4139 AC4: both values must be
// the ones MDM holds for the Mac the token was sent to, on every claim.
func TestManagedDeliveryTokenRefusesAnotherMac(t *testing.T) {
	t.Parallel()
	fixture := newPreauthorizedEnrollmentFixture(t)
	ctx := context.Background()
	service := newReusablePrepareService(t, fixture)
	for _, item := range []struct {
		name   string
		change func(*testing.T, *managedMac, *endpoint.PreauthorizedClaimInitiationInput)
	}{
		{"another serial number", func(_ *testing.T, _ *managedMac, input *endpoint.PreauthorizedClaimInitiationInput) {
			input.SerialNumber = "SERIAL-OTHER"
		}},
		{"another hardware UUID", func(_ *testing.T, _ *managedMac, input *endpoint.PreauthorizedClaimInitiationInput) {
			input.HardwareUUID = uuid.NewString()
		}},
		{"no serial number on record", func(t *testing.T, mac *managedMac, _ *endpoint.PreauthorizedClaimInitiationInput) {
			mac.exec(ctx, t, `UPDATE mdm_devices SET serial_number=NULL WHERE device_channel_id=$1`, mac.channel)
		}},
	} {
		t.Run(item.name, func(t *testing.T) {
			mac := newManagedMac(ctx, t, fixture)
			candidate := mac.agent(t, "other-mac")
			item.change(t, mac, &candidate.input)
			if _, err := service.InitiatePreauthorized(ctx, candidate.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Fatalf("initiate = %v, want forbidden", err)
			}
			mac.wantDelivery(ctx, t, "closed", "device-mismatch")
			mac.wantUses(ctx, t, 0)
			var audited int
			if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.agent-rollout.delivery-settled' AND subject_id=$1 AND data->>'outcome'='device-mismatch'`, mac.enrolment).Scan(&audited); err != nil || audited != 1 {
				t.Fatalf("audits = %d, %v; want one", audited, err)
			}
			// The closed delivery's token is dead for the right Mac too.
			if _, err := service.InitiatePreauthorized(ctx, mac.agent(t, "right-mac").input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
				t.Fatalf("token of a closed delivery = %v, want forbidden", err)
			}
		})
	}

	// One value without the other is not a claim, so it changes nothing.
	mac := newManagedMac(ctx, t, fixture)
	half := mac.agent(t, "half-named-mac")
	half.input.HardwareUUID = ""
	if _, err := service.InitiatePreauthorized(ctx, half.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("serial number alone = %v, want forbidden", err)
	}
	mac.wantDelivery(ctx, t, "delivered", "")

	// The same key asking again must still name the Mac.
	again := mac.agent(t, "replaying-mac")
	if created, err := service.InitiatePreauthorized(ctx, again.input); err != nil || !created.Created {
		t.Fatalf("initiate = %#v, %v", created, err)
	}
	if replay, err := service.InitiatePreauthorized(ctx, again.input); err != nil || replay.Created {
		t.Fatalf("replay = %#v, %v", replay, err)
	}
	again.input.SerialNumber = "SERIAL-OTHER"
	if _, err := service.InitiatePreauthorized(ctx, again.input); !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentForbidden) {
		t.Fatalf("replay naming another Mac = %v, want forbidden", err)
	}
	mac.wantDelivery(ctx, t, "closed", "device-mismatch")
}

func (mac *managedMac) wantUses(ctx context.Context, t *testing.T, want int) {
	t.Helper()
	var uses int
	if err := mac.fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM preauthorized_enrollment_authorization_uses WHERE authorization_id=$1`, mac.token).Scan(&uses); err != nil || uses != want {
		t.Fatalf("token uses = %d, %v; want %d", uses, err, want)
	}
}
