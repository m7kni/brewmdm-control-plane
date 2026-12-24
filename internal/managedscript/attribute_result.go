package managedscript

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// The endpoint lock serialises run IDs across both receipt tables. ActiveScripts
// also holds the definition publication fence through the inventory write.
func acceptObservation(ctx context.Context, tx pgx.Tx, session deviceauthority.Session, run parsedResult, raw []byte) (Result, error) {
	scripts, err := customattribute.ActiveScripts(ctx, tx)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	var source customattribute.ActiveScript
	for _, script := range scripts {
		if script.ScriptID == run.script.String() {
			source = script
			break
		}
	}
	if source.Revision != run.observation.ScriptRevision {
		return Result{}, ErrInvalid
	}
	permit, err := loadScriptPermit(ctx, tx, session, run)
	if err != nil {
		return Result{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Result{}, ErrUnavailable
	}
	if !now.Before(session.IdleExpiresAt) || !now.Before(session.AbsoluteExpiry) {
		return Result{}, ErrUnauthorized
	}
	if !permit.matches(run, source) {
		return Result{}, ErrInvalid
	}
	observation, err := projectObservation(run, source)
	if err != nil {
		return Result{}, err
	}
	result, err := recordAttempt(ctx, tx, run, raw, now)
	if err != nil {
		return Result{}, err
	}
	if err := customattribute.ApplyScriptResultTx(ctx, tx, session.DeviceID, observation); err != nil {
		if errors.Is(err, customattribute.ErrInvalidInput) || errors.Is(err, customattribute.ErrSupersededScript) {
			return Result{}, ErrInvalid
		}
		return Result{}, ErrUnavailable
	}
	return result, nil
}

// recordAttempt stores a run that its permit allowed. A start the server has
// not reached yet comes from a device clock that runs ahead. The same report is
// good once the server gets there, so the device must keep it and try again.
func recordAttempt(ctx context.Context, tx pgx.Tx, run parsedResult, raw []byte, now time.Time) (Result, error) {
	if run.startedAt.After(now) {
		return Result{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO managed_script_attempts
		(device_id,effective_revision,script_id,script_revision,purpose,run_id,started_at,result_digest,result_body,received_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, run.device, run.effective, run.script, run.scriptRevision, run.purpose, run.run, run.startedAt, run.digest[:], raw, now); err != nil {
		return Result{}, ErrUnavailable
	}
	return Result{Status: "committed", RunID: run.run.String(), ReceivedAt: now.UTC()}, nil
}

type scriptPermit struct {
	transport, publicKey, readerDigest, payloadDigest, envelopeDigest []byte
	capabilities                                                      []string
	epoch, baseline, interval                                         uint64
	issued, expires                                                   time.Time
	definition, valueType, trigger                                    string
	source                                                            uuid.UUID
}

// The issuing session is historical. Require the exact authenticated reader
// set on the reporting session too, without treating its claims as a permit.
// The permit may belong to a policy that a newer revision has replaced: the run
// started under it, however late the report arrives.
func loadScriptPermit(ctx context.Context, tx pgx.Tx, session deviceauthority.Session, run parsedResult) (scriptPermit, error) {
	var p scriptPermit
	err := tx.QueryRow(ctx, `SELECT b.transport,k.public_key,b.reader_capability_set_digest,b.canonical_payload_digest,b.authenticated_envelope_digest,
		s.reader_capabilities,k.epoch,b.baseline_revision,coalesce(p.interval_seconds,0),b.issued_at,p.expires_at,coalesce(p.definition_id::text,''),coalesce(p.value_type,''),p.trigger_kind,p.source_id
		FROM managed_script_permits p
		JOIN policy_reader_issuances i USING(device_id,effective_revision)
		JOIN policy_effective_bundles b USING(device_id,effective_revision)
		JOIN policy_device_heads h ON h.device_id=p.device_id AND h.highest_effective_revision>=p.effective_revision
		JOIN policy_signing_roots k ON k.instance_id=i.instance_id AND k.epoch=b.signing_epoch
		JOIN managed_script_readiness r ON r.device_id=p.device_id AND r.instance_id=i.instance_id
		JOIN device_sessions s ON s.device_id=p.device_id AND s.id=$6
		WHERE p.device_id=$1 AND p.effective_revision=$2 AND p.script_id=$3 AND p.script_revision=$4
		AND i.instance_id=$5 AND i.tier IN ('scripts','combined') AND p.purpose=$8
		AND (p.purpose='attribute' OR (p.purpose='library' AND p.definition_id IS NULL AND p.value_type IS NULL
			AND r.publication_id IS NOT NULL AND NOT b.setup_delivery_preissued
			AND EXISTS (SELECT FROM policy_delivery_records d WHERE d.endpoint_id=p.device_id AND d.effective_revision=p.effective_revision AND d.baseline_revision=b.baseline_revision)
			AND EXISTS (SELECT FROM device_authentication_challenges c WHERE c.id=s.authentication_challenge_id
				AND c.device_id=s.device_id AND c.key_id=s.key_id AND c.status='consumed' AND c.purpose='device-session'
				AND c.consumed_at IS NOT NULL AND c.reader_capabilities=s.reader_capabilities)))
		AND issued_script_reader(p.device_id,p.effective_revision) AND sha256(b.transport)=b.transport_digest
		AND sha256(k.public_key)=k.public_key_fingerprint
		AND NOT EXISTS (SELECT FROM managed_script_attempts a WHERE a.device_id=p.device_id AND a.script_id=p.script_id
			AND a.script_revision=p.script_revision AND (a.started_at >= $7 OR
			(p.purpose='library' AND (p.interval_seconds IS NULL OR a.started_at + p.interval_seconds * interval '1 second' > $7))))
		AND NOT EXISTS (SELECT FROM custom_attribute_values v WHERE v.device_id=p.device_id AND v.definition_id=p.definition_id
			AND (v.script_revision>p.script_revision OR (v.script_revision=p.script_revision AND v.last_attempt_at >= $7)))
		FOR SHARE OF h,k,r`, run.device, run.effective, run.script, run.scriptRevision, run.instance, session.ID, run.startedAt, run.purpose).Scan(
		&p.transport, &p.publicKey, &p.readerDigest, &p.payloadDigest, &p.envelopeDigest, &p.capabilities, &p.epoch, &p.baseline, &p.interval, &p.issued, &p.expires, &p.definition, &p.valueType, &p.trigger, &p.source)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrInvalid
	}
	if err != nil {
		return p, ErrUnavailable
	}
	return p, nil
}

func matchesWireNumber(stored int64, signed uint64) bool {
	return stored >= 0 && uint64(stored) == signed
}

// scriptPolicy is the part of an authenticated v11 or v12 policy that a script
// result is matched to.
type scriptPolicy struct {
	identity           protocol.PolicyIdentityV1
	payloadDigest      string
	baseline, issuedAt uint64
	scripts            []protocol.ManagedScriptV3
}

// authenticate verifies the stored policy under the reader set of the reporting
// session, which must be the set it was issued to. The set alone chooses the
// envelope version. Both versions refuse a policy with an expired script.
func (p scriptPermit) authenticate(trust protocol.ActiveEffectivePolicyTrust, at uint64) (scriptPolicy, bool) {
	stored := hex.EncodeToString(p.readerDigest)
	if deviceauthv2.ValidCombinedReaderSetV10(p.capabilities) {
		set, err := deviceauthv2.ReaderCapabilitySetDigestV10(p.capabilities)
		if err != nil || set != stored {
			return scriptPolicy{}, false
		}
		bundle, standing, err := protocol.AuthenticateEffectivePolicyV12(p.transport, p.capabilities, trust, at)
		return scriptPolicy{identity: standing.Identity(), payloadDigest: bundle.CanonicalPayloadSHA256, baseline: bundle.BaselineRevision, issuedAt: bundle.IssuedAt, scripts: bundle.Payload.ManagedScripts}, err == nil
	}
	set, err := deviceauthv2.ReaderCapabilitySetDigestV9(p.capabilities)
	if err != nil || set != stored {
		return scriptPolicy{}, false
	}
	bundle, identity, err := protocol.AuthenticateEffectivePolicyV11(p.transport, p.capabilities, trust, at)
	return scriptPolicy{identity: identity, payloadDigest: bundle.CanonicalPayloadSHA256, baseline: bundle.BaselineRevision, issuedAt: bundle.IssuedAt, scripts: bundle.Payload.ManagedScripts}, err == nil
}

// Authenticate the stored policy as of its issue. The protocol refuses a whole
// policy once any entry in it has expired, and a sibling's expiry says nothing
// about this run. The permit holds the run's start to its own expiry, which must
// equal the signed one. A Mac that was offline may report long after that.
func (p scriptPermit) authenticatedEntry(run parsedResult) (protocol.ManagedScriptV3, bool) {
	var empty protocol.ManagedScriptV3
	if p.issued.Unix() < 0 || !run.startedAt.Before(p.expires) || run.startedAt.Unix() < p.issued.Unix() ||
		p.expires.Nanosecond() != 0 {
		return empty, false
	}
	encode := base64.RawURLEncoding.EncodeToString
	trust := protocol.ActiveEffectivePolicyTrust{InstanceID: run.instance.String(), DeviceID: run.device.String(), SigningKeyEpoch: p.epoch, PublicKey: encode(p.publicKey)}
	policy, ok := p.authenticate(trust, uint64(p.issued.Unix())) // #nosec G115 -- checked non-negative above.
	if !ok || policy.identity.AuthenticatedEnvelopeDigest != encode(p.envelopeDigest) ||
		policy.payloadDigest != encode(p.payloadDigest) || !matchesWireNumber(run.effective, policy.identity.EffectiveRevision) ||
		policy.baseline != p.baseline || !matchesWireNumber(p.issued.Unix(), policy.issuedAt) {
		return empty, false
	}
	for _, entry := range policy.scripts {
		if entry.ScriptID == run.script.String() && entry.SourceID == p.source.String() && matchesWireNumber(run.scriptRevision, entry.ScriptRevision) && entry.Trigger == p.trigger && matchesWireNumber(p.expires.Unix(), entry.ExpiresAt) {
			return entry, true
		}
	}
	return empty, false
}

// The signed interval is the schedule at issue. Settings may have changed it
// since, which does not make the same script revision's value wrong.
func (p scriptPermit) matches(run parsedResult, source customattribute.ActiveScript) bool {
	entry, ok := p.authenticatedEntry(run)
	return ok && p.definition == source.DefinitionID && p.valueType == source.ValueType && entry.SourceID == source.ScriptID && entry.ScriptRevision == source.Revision &&
		entry.Purpose == run.observation.Purpose && entry.Trigger == "assignment" &&
		matchesWireNumber(p.expires.Unix(), entry.ExpiresAt) && entry.Schedule.IntervalSeconds != nil &&
		*entry.Schedule.IntervalSeconds == p.interval &&
		entry.Attribute != nil && entry.Attribute.DefinitionID == p.definition && entry.Attribute.ValueType == p.valueType &&
		entry.ExecutionContext == "daemon-non-root" && entry.Interpreter == source.Interpreter && entry.Body == source.Body &&
		matchesWireNumber(source.TimeoutMilliseconds, entry.RunLimits.TimeoutMilliseconds) &&
		matchesWireNumber(source.OutputBytesPerStream, entry.RunLimits.OutputBytesPerStream)
}

// The protocol projection helper is v6-only. Apply the result-v1 failure
// vocabulary directly, without converting a signed v11 policy to v6.
func projectObservation(run parsedResult, source customattribute.ActiveScript) (customattribute.ScriptResult, error) {
	observation := customattribute.ScriptResult{DefinitionID: source.DefinitionID, ValueType: source.ValueType, ScriptRevision: source.Revision, StartedAt: run.startedAt}
	for _, stream := range []*protocol.ManagedScriptStreamV1{run.stdout, run.stderr} {
		if stream != nil && int64(len(stream.MaskedText)) > source.OutputBytesPerStream {
			return observation, ErrInvalid
		}
	}
	attr := run.observation.Attribute
	switch run.outcomeKind {
	case protocol.ManagedScriptResultV1OutcomeRefused:
		observation.Failure = "refused-" + *run.reason
	case protocol.ManagedScriptResultV1OutcomeExited:
		switch {
		case *run.exit != 0:
			observation.Failure = "exited-nonzero"
		case run.stdout.Truncated || run.stderr.Truncated:
			observation.Failure = "truncated"
		case attr == nil:
			observation.Failure = protocol.ManagedScriptResultV1OutcomeOutputUnavailable
		case attr.UnavailableReason != "":
			observation.Failure = attr.UnavailableReason
		case attr.DefinitionID != source.DefinitionID || attr.ValueType != source.ValueType || json.Unmarshal(attr.Value, &observation.Value) != nil:
			return observation, ErrInvalid
		}
	default:
		observation.Failure = run.outcomeKind
	}
	return observation, nil
}
