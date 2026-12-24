package pkgcatalogue_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupprogress"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyack"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type setupEvidenceFixture struct {
	setupFixture
	enrolment, endpointID uuid.UUID
	channel               string
	token                 endpoint.SessionTokenDigest
	policy                *policy.Service
	ack                   *policyack.Service
}

func newSetupEvidenceFixture(t *testing.T) setupEvidenceFixture {
	t.Helper()
	f := setupEvidenceFixture{setupFixture: newSetupFixture(t)}
	f.enrolment = f.mac(t, 8191)
	f.token, f.endpointID = f.silentMac(t, f.enrolment)
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, f.enrolment).Scan(&f.channel); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE brewmdm_instance_identity SET public_origin='https://control.example.test',agent_origin='https://control.example.test' WHERE singleton`)
	f.exec(t, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '1 hour',absolute_expires_at=clock_timestamp()+interval '2 hours' WHERE id=$1`, f.owner.ID)
	key := sha256.Sum256([]byte("synthetic policy wrapping key"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, key[:])
	if err != nil {
		t.Fatal(err)
	}
	f.policy = policy.NewService(f.h.ApplicationPool(), keys, audit.NewPostgresAppender())
	f.ack = policyack.NewService(f.h.ApplicationPool())
	return f
}

func (f setupEvidenceFixture) activatePolicy(t *testing.T) {
	t.Helper()
	section := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	input, err := policy.NewAuthoringInput(section, section)
	if err != nil {
		t.Fatal(err)
	}
	key, digest := sha256.Sum256([]byte("first setup baseline")), sha256.Sum256([]byte("open setup baseline"))
	request, err := policy.NewActivationRequest(f.owner.UserID, f.owner.ID, 0, key[:], digest[:], input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.policy.Activate(f.ctx, request); err != nil {
		t.Fatalf("activate policy: %v", err)
	}
}

func (f setupEvidenceFixture) deliverPolicy(t *testing.T) uint64 {
	t.Helper()
	raw, err := f.policy.Effective(f.ctx, f.token)
	if err != nil {
		t.Fatalf("deliver policy: %v", err)
	}
	bundle, err := protocol.DecodeEffectivePolicyTransportV2(raw)
	if err != nil || bundle.DeviceID != f.endpointID.String() || bundle.EffectiveRevision == 0 {
		t.Fatalf("delivery did not name the endpoint and revision: %v", err)
	}
	return bundle.EffectiveRevision
}

func setupAppliedReceipt(revision uint64) []byte {
	return fmt.Appendf(nil, `{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":%q,"effectiveRevision":%d,"outcome":"applied","occurredAt":"2026-08-12T10:15:30Z"}`, uuid.NewString(), revision)
}

func (f setupEvidenceFixture) receipt(t *testing.T, raw []byte, status string) time.Time {
	t.Helper()
	result, err := f.ack.Accept(f.ctx, f.token, raw)
	if err != nil || result.Status != status || result.ReceivedAt.IsZero() {
		t.Fatalf("acknowledgement = %+v, %v; want %s with a receipt time", result, err, status)
	}
	return result.ReceivedAt
}

func (f setupEvidenceFixture) wantEvidence(t *testing.T, when string, contact, applied *time.Time) {
	t.Helper()
	got, tasks := f.read(t, f.enrolment)
	for _, want := range []struct {
		name string
		at   *time.Time
	}{{setupprogress.TaskAgent, contact}, {setupprogress.TaskPolicy, applied}} {
		task := tasks[want.name]
		if want.at == nil {
			if task.State != setupprogress.StateUnknown || task.Source != nil || task.EvidencedAt != nil {
				t.Errorf("%s: %s = %+v, want Unknown without a time or source", when, want.name, task)
			}
		} else if task.State != setupprogress.StateDone || task.Source == nil || *task.Source != setupprogress.SourceAgent || task.EvidencedAt == nil || !task.EvidencedAt.Equal(*want.at) {
			t.Errorf("%s: %s = %+v, want Done from agent at %v", when, want.name, task, *want.at)
		}
	}
	if (got.AgentLastContactAt == nil) != (contact == nil) || contact != nil && !got.AgentLastContactAt.Equal(*contact) {
		t.Errorf("%s: contact summary = %v, want %v", when, got.AgentLastContactAt, contact)
	}
}

func (f setupEvidenceFixture) lockChannel(t *testing.T) pgx.Tx {
	t.Helper()
	tx, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(f.ctx), time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	})
	if err := mdm.LockDeviceChannel(f.ctx, tx, f.channel); err != nil {
		t.Fatal(err)
	}
	return tx
}

// Start the next MDM generation in a transaction so tests can choose when it
// becomes visible. The schema trigger records its Authenticate event.
func (f setupEvidenceFixture) rotateGeneration(t *testing.T, tx pgx.Tx) {
	t.Helper()
	for _, query := range []string{
		`DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`,
		`DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`,
		`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`,
		`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`,
	} {
		if _, err := tx.Exec(f.ctx, query, f.enrolment); err != nil {
			t.Fatal(err)
		}
	}
}

// Preserve the device channel and generation so replacement tests the exact
// enrolment ID, not a second change of generation.
func (f *setupEvidenceFixture) replaceEnrolment(t *testing.T, tx pgx.Tx) {
	t.Helper()
	if _, err := tx.Exec(f.ctx, `DELETE FROM mdm_enrolments WHERE id=$1`, f.enrolment); err != nil {
		t.Fatal(err)
	}
	f.enrolment = uuid.New()
	if _, err := tx.Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised)
 VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, f.enrolment, f.channel); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, f.enrolment); err != nil {
		t.Fatal(err)
	}
}

func TestSetupProgressEvidenceFirstPolicyDelivery(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name       string
		generation bool
	}{
		{"older generation", true},
		{"replaced enrolment", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newSetupEvidenceFixture(t)
			f.activatePolicy(t)
			revision := f.deliverPolicy(t)
			f.wantEvidence(t, "first delivery is not acknowledgement or contact", nil, nil)
			if _, err := f.ack.Accept(f.ctx, f.token, setupAppliedReceipt(revision+1)); !errors.Is(err, policyack.ErrUndelivered) {
				t.Fatalf("undelivered revision: %v", err)
			}
			body := setupAppliedReceipt(revision)
			applied := f.receipt(t, body, "committed")
			f.wantEvidence(t, "first receipt for the delivered revision", nil, &applied)

			before, _ := f.read(t, f.enrolment)
			tx := f.lockChannel(t)
			if test.generation {
				f.rotateGeneration(t, tx)
			} else {
				f.replaceEnrolment(t, tx)
			}
			if err := tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			after, tasks := f.read(t, f.enrolment)
			if before.Generation == nil || after.Generation == nil || (*before.Generation != *after.Generation) != test.generation ||
				(before.EnrolmentID == after.EnrolmentID) != test.generation || tasks[setupprogress.TaskEnrolment].State != setupprogress.StateDone {
				t.Fatalf("fixture did not replace exactly one coordinate of an active enrolment: before %+v, after %+v", before, after)
			}
			f.wantEvidence(t, "retained old receipt", nil, nil)
			if replay := f.receipt(t, body, "replayed"); !replay.Equal(applied) {
				t.Fatalf("replay time = %v, want %v", replay, applied)
			}
			f.receipt(t, setupAppliedReceipt(revision), "committed")
			f.wantEvidence(t, "late receipt for an old delivery of the same revision", nil, nil)
		})
	}
}

func TestSetupProgressEvidenceContendedFirstDelivery(t *testing.T) {
	t.Parallel()
	f := newSetupEvidenceFixture(t)
	f.activatePolicy(t)
	before, _ := f.read(t, f.enrolment)
	tx := f.lockChannel(t)
	f.rotateGeneration(t, tx)
	// Real first delivery runs while the previous generation is visible and
	// the lifecycle writer holds the channel lock. Policy serving must not
	// wait on a lock that can be held above the agent authority locks.
	revision := f.deliverPolicy(t)
	f.receipt(t, setupAppliedReceipt(revision), "committed")
	f.wantEvidence(t, "receipt while the still-visible generation is contended", nil, nil)
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	after, tasks := f.read(t, f.enrolment)
	if before.Generation == nil || after.Generation == nil || *before.Generation == *after.Generation || tasks[setupprogress.TaskEnrolment].State != setupprogress.StateDone {
		t.Fatalf("generation did not rotate and reactivate: %+v", after)
	}
	if again := f.deliverPolicy(t); again != revision {
		t.Fatalf("unchanged fetch revision = %d, want %d", again, revision)
	}
	f.receipt(t, setupAppliedReceipt(revision), "committed")
	f.wantEvidence(t, "late receipt for the first delivery in the older generation", nil, nil)
}

func TestSetupProgressEvidenceContendedReceipt(t *testing.T) {
	t.Parallel()
	f := newSetupEvidenceFixture(t)
	f.activatePolicy(t)
	revision := f.deliverPolicy(t)
	body := setupAppliedReceipt(revision)
	tx := f.lockChannel(t)
	at := f.receipt(t, body, "committed")
	f.wantEvidence(t, "receipt contended after a bound delivery", nil, nil)
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if replay := f.receipt(t, body, "replayed"); !replay.Equal(at) {
		t.Fatalf("replay time = %v, want %v", replay, at)
	}
	f.wantEvidence(t, "replay does not upgrade a contended receipt", nil, nil)
	fresh := f.receipt(t, setupAppliedReceipt(revision), "committed")
	f.wantEvidence(t, "new receipt for the still-current delivery", nil, &fresh)
}

func TestSetupProgressEvidenceLegacyBundle(t *testing.T) {
	t.Parallel()
	f := newSetupEvidenceFixture(t)
	f.activatePolicy(t)
	// Seed the retained revision as it would look after the additive migration:
	// still signed and current, but with no activation-time producer marker.
	f.exec(t, `UPDATE policy_effective_bundles SET setup_delivery_preissued=false WHERE device_id=$1
		AND effective_revision=(SELECT highest_effective_revision FROM policy_device_heads WHERE device_id=$1)`, f.endpointID)
	revision := f.deliverPolicy(t)
	// A retained bundle without first-delivery proof models pre-cutover data.
	f.exec(t, `DELETE FROM policy_delivery_records WHERE endpoint_id=$1 AND effective_revision=$2`, f.endpointID, revision)
	if again := f.deliverPolicy(t); again != revision {
		t.Fatalf("retained bundle fetched at revision %d, want %d", again, revision)
	}
	f.receipt(t, setupAppliedReceipt(revision), "committed")
	f.wantEvidence(t, "refetch of a pre-cutover bundle does not prove first delivery", nil, nil)
}

func TestSetupProgressEvidenceAuthenticatedContact(t *testing.T) {
	t.Parallel()
	f := newSetupEvidenceFixture(t)
	var keyID uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM device_keys WHERE device_id=$1`, f.endpointID).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE device_keys SET public_key=$2 WHERE id=$1`, keyID, public)
	challengeService := device.NewAuthenticationChallengeService(f.h.ApplicationPool(), nil)
	sessionService := device.NewAuthenticationSessionService(f.h.ApplicationPool(), audit.NewPostgresAppender(), nil)
	issue := func() device.AuthenticationChallenge {
		t.Helper()
		challenge, err := challengeService.Issue(f.ctx, device.AuthenticationChallengeRequest{
			UnsignedBody: fmt.Appendf(nil, `{"deviceId":%q,"keyId":%q}`, f.endpointID.String(), keyID.String()),
		})
		if err != nil {
			t.Fatal(err)
		}
		return challenge
	}
	complete := func(challenge device.AuthenticationChallenge) time.Time {
		t.Helper()
		request, verifier := signedSetupContact(t, key, challenge)
		result, err := sessionService.Complete(f.ctx, request, verifier)
		if err != nil || result.CredentialState != endpoint.CredentialIssued {
			t.Fatalf("signed proof did not issue a session: %v", err)
		}
		return result.Receipt.IssuedAt.Truncate(time.Microsecond)
	}
	f.wantEvidence(t, "match and existing session only", nil, nil)
	at := complete(issue())
	f.wantEvidence(t, "fresh authenticated contact", &at, nil)
	pending := issue()
	tx := f.lockChannel(t)
	f.rotateGeneration(t, tx)
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE mdm_agent_device_correlations SET evaluated_at=clock_timestamp() WHERE agent_device_id=$1`, f.endpointID)
	_ = complete(pending)
	f.wantEvidence(t, "new evaluation and completion of an older challenge", nil, nil)
	current := complete(issue())
	f.wantEvidence(t, "authenticated contact in the new generation", &current, nil)

	pending = issue()
	tx = f.lockChannel(t)
	f.replaceEnrolment(t, tx)
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	_ = complete(pending)
	f.wantEvidence(t, "completion of a challenge issued for a replaced enrolment", nil, nil)
	current = complete(issue())
	f.wantEvidence(t, "authenticated contact for the replacement enrolment", &current, nil)
}

func signedSetupContact(t *testing.T, key *ecdsa.PrivateKey, c device.AuthenticationChallenge) (device.AuthenticationSessionRequest, *endpoint.DeviceAuthV2Verifier) {
	t.Helper()
	bodyDigest := base64.RawURLEncoding.EncodeToString(c.BodyDigest)
	issuedAt, expiresAt := c.IssuedAt.Unix(), c.ExpiresAt.Unix()
	if issuedAt < 0 || expiresAt < 0 {
		t.Fatal("device challenge uses a timestamp before the Unix epoch")
		return device.AuthenticationSessionRequest{}, nil
	}
	signed, err := deviceauthv2.BuildSignedBytes(deviceauthv2.SignedEnvelope{
		ProtocolVersion: uint8(deviceauthv2.DeviceAuthenticationV2ProtocolVersion),
		InstanceID:      c.InstanceID, ProofKind: "device-session", Challenge: c.Challenge,
		ChallengeID: c.ChallengeID, DeviceID: c.DeviceID, KeyID: c.KeyID,
		Method: "POST", RegisteredRoute: "/agent/v1/authentication/session",
		IssuedAt: uint64(issuedAt), ExpiresAt: uint64(expiresAt), BodyDigest: bodyDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	n := key.Params().N
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		s.Sub(n, s)
	}
	signature := make([]byte, deviceauthv2.DeviceAuthenticationV2SignatureBytes)
	width := len(signature) / 2
	r.FillBytes(signature[:width])
	s.FillBytes(signature[width:])
	idempotency := sha256.Sum256([]byte(c.ChallengeID))
	return device.AuthenticationSessionRequest{
		DeviceID: c.DeviceID, KeyID: c.KeyID, ChallengeID: c.ChallengeID,
		IdempotencyDigest: idempotency[:], UnsignedBody: fmt.Appendf(nil, `{"challengeId":%q}`, c.ChallengeID),
	}, endpoint.NewDeviceAuthV2Verifier(endpoint.CompactProofSubmission{
		Challenge: c.Challenge, ChallengeID: c.ChallengeID, DeviceID: c.DeviceID,
		KeyID: c.KeyID, BodyDigest: bodyDigest, Signature: base64.RawURLEncoding.EncodeToString(signature),
	})
}
