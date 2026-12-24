package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/policykeytest"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestManagedScriptMountedAttributeReceipts(t *testing.T) {
	t.Parallel()
	f := newMountedReadinessPostgresFixture(t)
	ctx, pool := t.Context(), f.h.ApplicationPool()
	owner := seedBaselineOwnerSession(ctx, t, f.h, true)
	inventory := customattribute.NewService(pool)
	definition := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Cycle count", ValueType: "integer", Script: &customattribute.Script{Interpreter: "zsh", Body: "echo 17", IntervalSeconds: 3600}}
	unsigned := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Other count", ValueType: "integer", Script: &customattribute.Script{Interpreter: "zsh", Body: "echo 42", IntervalSeconds: 3600}}
	if _, err := inventory.Create(ctx, owner, 0, []customattribute.Definition{definition, unsigned}); err != nil {
		t.Fatal(err)
	}
	entry, issued := issueAttributeFixture(t, &f, owner.UserID, definition, 3700)
	zero := uint64(0)
	report := protocol.ManagedScriptResultV1{SchemaID: protocol.ManagedScriptResultV1SchemaID, InstanceID: f.instance.String(), DeviceID: f.device.String(), EffectiveRevision: 1, ScriptID: entry.ScriptID, ScriptRevision: 1, RunID: uuid.NewString(), Purpose: "attribute", StartedAt: issued, DurationMilliseconds: 100,
		Outcome: protocol.ManagedScriptOutcomeV1{Kind: "exited", ExitCode: &zero}, Stdout: &protocol.ManagedScriptStreamV1{MaskedText: "private fixture"}, Stderr: &protocol.ManagedScriptStreamV1{},
		Attribute: &protocol.ManagedScriptResultAttributeV1{DefinitionID: definition.DefinitionID, ValueType: "integer", Value: json.RawMessage(`17`)}}
	encode := func(value protocol.ManagedScriptResultV1) []byte {
		t.Helper()
		raw, err := protocol.EncodeManagedScriptResultV1(value)
		if err != nil {
			t.Fatal(err)
		}
		return append(raw, '\n')
	}
	post := func(raw []byte, code int, status string) time.Time {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, readinessOrigin+agentManagedScriptResultsPath, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+f.bearer)
		w := httptest.NewRecorder()
		f.handler.ServeHTTP(w, req)
		if w.Code != code || bytes.Contains(w.Body.Bytes(), []byte("private fixture")) {
			t.Fatalf("attribute receipt: got HTTP %d, want %d and no output", w.Code, code)
		}
		var reply struct {
			Status  string
			Receipt struct {
				RunID      string
				AcceptedAt time.Time
			}
		}
		if code == http.StatusOK && (json.Unmarshal(w.Body.Bytes(), &reply) != nil || reply.Status != status || reply.Receipt.AcceptedAt.IsZero() || !bytes.Contains(raw, []byte(reply.Receipt.RunID)) || reply.Receipt.RunID == "") {
			t.Fatalf("expected %s run receipt", status)
		}
		return reply.Receipt.AcceptedAt
	}
	// Nobody has chosen who this script runs as, so its value is never current.
	read := func(failure string, attempt uint64) {
		t.Helper()
		_, values, err := inventory.List(ctx, owner)
		if err != nil || len(values) != 1 {
			t.Fatal("expected one authorised observation")
		}
		v := values[0]
		wantAttempt := int64(attempt)   // #nosec G115 -- contemporary fixture time in Unix seconds.
		wantCollection := int64(issued) // #nosec G115 -- contemporary fixture time in Unix seconds.
		if v.DeviceID != report.DeviceID || v.DefinitionID != definition.DefinitionID || v.ValueType != "integer" || v.Value != float64(17) ||
			v.Source != "script" || v.ScriptRevision != 1 || !v.Stale || v.LastError != failure ||
			v.LastAttemptAt == nil || v.LastAttemptAt.Unix() != wantAttempt || v.CollectedAt.Unix() != wantCollection {
			t.Fatal("unexpected typed value, collection time or last attempt")
		}
	}
	raw := encode(report)
	accepted := post(raw, 200, "committed")
	read("", issued)
	post(bytes.TrimSpace(raw), 409, "")
	bad := report
	bad.RunID, bad.StartedAt = uuid.NewString(), issued+3600
	bad.Attribute = &protocol.ManagedScriptResultAttributeV1{DefinitionID: uuid.NewString(), ValueType: "integer", Value: json.RawMessage(`31`)}
	post(encode(bad), 400, "")
	// An application-role permit with a legitimate source and current reader
	// issuance is still insufficient if the signed bytes omit that script.
	if err := pool.QueryRow(ctx, `INSERT INTO managed_script_permits(device_id,effective_revision,script_id,source_id,script_revision,purpose,trigger_kind,interval_seconds,expires_at,definition_id,value_type)
		SELECT $1,1,script_id,script_id,revision,'attribute','assignment',interval_seconds,to_timestamp($2::bigint),definition_id,'integer'
		FROM custom_attribute_scripts WHERE definition_id=$3 RETURNING script_id::text`, f.device, entry.ExpiresAt, unsigned.DefinitionID).Scan(&bad.ScriptID); err != nil {
		t.Fatal(err)
	}
	bad.Attribute.DefinitionID = unsigned.DefinitionID
	post(encode(bad), 400, "")
	bad.ScriptID, bad.Attribute = report.ScriptID, report.Attribute
	bad.ScriptRevision++
	post(encode(bad), 400, "")
	bad.ScriptRevision, bad.EffectiveRevision = 1, 2
	post(encode(bad), 400, "")
	read("", issued)
	ahead := report
	ahead.RunID, ahead.StartedAt = uuid.NewString(), entry.ExpiresAt-1
	post(encode(ahead), 503, "")
	ahead.StartedAt = entry.ExpiresAt
	post(encode(ahead), 400, "")
	read("", issued)
	failed := report
	failed.RunID, failed.StartedAt, failed.Attribute = uuid.NewString(), issued+3600, nil
	failed.Outcome = protocol.ManagedScriptOutcomeV1{Kind: "timed-out"}
	failure := encode(failed)
	post(failure, 200, "committed")
	read("timed-out", failed.StartedAt)
	if !post(raw, 200, "replayed").Equal(accepted) {
		t.Fatal("retry changed the receipt time")
	}
	older := report
	older.RunID = uuid.NewString()
	post(encode(older), 400, "")
	if _, err := pool.Exec(ctx, `UPDATE policy_device_heads SET highest_effective_revision=2 WHERE device_id=$1`, f.device); err != nil {
		t.Fatal(err)
	}
	// The permit is unexpired, so neither a newer policy nor a new policy key
	// discards its run.
	policykeytest.Replace(ctx, t, pool)
	late := failed
	late.RunID, late.StartedAt = uuid.NewString(), issued+3601
	post(encode(late), 200, "committed")
	read("timed-out", late.StartedAt)
	var exact bool
	if err := pool.QueryRow(ctx, `SELECT count(*)=3 AND bool_and(purpose='attribute' AND NOT once_only) AND bool_or(result_body=$2) AND bool_or(result_body=$3) FROM managed_script_attempts WHERE device_id=$1`, f.device, raw, failure).Scan(&exact); err != nil || !exact {
		t.Fatal("expected exactly the three accepted reports")
	}
}

// The Mac masks its output before it reports it. A masked text is not what the
// script printed, so it is never the attribute's value.
func TestManagedScriptMountedMaskedOutputIsNoValue(t *testing.T) {
	f := newMountedReadinessPostgresFixture(t)
	owner := seedBaselineOwnerSession(t.Context(), t, f.h, true)
	inventory := customattribute.NewService(f.h.ApplicationPool())
	definition := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Sign-in rule", ValueType: "string", Script: &customattribute.Script{Interpreter: "zsh", Body: "echo fixture", IntervalSeconds: 3600}}
	if _, err := inventory.Create(t.Context(), owner, 0, []customattribute.Definition{definition}); err != nil {
		t.Fatal(err)
	}
	entry, issued := issueAttributeFixture(t, &f, owner.UserID, definition, 3700)
	report := func(started uint64, value string) {
		t.Helper()
		if code := postAttributeFixture(t, f, entry, started, value); code != http.StatusOK {
			t.Fatalf("report of %q returned %d, want 200", value, code)
		}
	}
	read := func(want, failure string) {
		t.Helper()
		_, values, err := inventory.List(t.Context(), owner)
		if err != nil || len(values) != 1 {
			t.Fatalf("observations = %+v, %v", values, err)
		}
		if v := values[0]; v.Value != want || !v.Stale || v.LastError != failure {
			t.Fatalf("attribute = %v (stale %t, error %q), want %q (stale, error %q)", v.Value, v.Stale, v.LastError, want, failure)
		}
	}
	report(issued, "Password: not set")
	read("Password: not set", "")
	report(issued+3600, "Password: [REDACTED]")
	read("Password: not set", "output-unavailable")
	report(issued+3601, "Rule set: 4\nhttps://[REDACTED]@example.test")
	read("Password: not set", "output-unavailable")
	report(issued+3602, "Rule set: 4")
	read("Rule set: 4", "")
}

// A Mac that was offline reports a run after its signed entry has expired. The
// run happened while the entry was valid, so it is kept. The switch to script
// work marked the values of older scripts stale, and a late run does not undo that.
func TestManagedScriptMountedLateReceipt(t *testing.T) {
	f := newMountedReadinessPostgresFixture(t)
	owner := seedBaselineOwnerSession(t.Context(), t, f.h, true)
	inventory := customattribute.NewService(f.h.ApplicationPool())
	definition := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Department", ValueType: "string", Script: &customattribute.Script{Interpreter: "zsh", Body: "echo fixture", IntervalSeconds: 3600}}
	if _, err := inventory.Create(t.Context(), owner, 0, []customattribute.Definition{definition}); err != nil {
		t.Fatal(err)
	}
	const tenDays = 10 * 24 * 3600
	entry, issued := issueAttributeFixture(t, &f, owner.UserID, definition, tenDays)
	for name, started := range map[string]uint64{"at the expiry": entry.ExpiresAt, "before the policy": issued - 1} {
		if code := postAttributeFixture(t, f, entry, started, "Engineering"); code != http.StatusBadRequest {
			t.Fatalf("late report of a run that started %s returned %d, want 400", name, code)
		}
	}
	if code := postAttributeFixture(t, f, entry, issued, "Sales"); code != http.StatusOK {
		t.Fatalf("report before the switch returned %d, want 200", code)
	}
	if tag, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE custom_attribute_values SET stale=true WHERE source='script'`); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("mark the older value stale: %v", err)
	}
	started := entry.ExpiresAt - 1
	if code := postAttributeFixture(t, f, entry, started, "Engineering"); code != http.StatusOK {
		t.Fatalf("late report of a permitted run returned %d, want 200", code)
	}
	_, values, err := inventory.List(t.Context(), owner)
	if err != nil || len(values) != 1 || values[0].Value != "Engineering" || uint64(values[0].CollectedAt.Unix()) != started { // #nosec G115 -- contemporary fixture time.
		t.Fatalf("observations = %+v, %v, want the value with the time of its run", values, err)
	}
	if !values[0].Stale {
		t.Fatal("a late run made a value current that no Mac renews")
	}
	var kept int
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM managed_script_attempts WHERE device_id=$1`, f.device).Scan(&kept); err != nil || kept != 2 {
		t.Fatalf("history holds %d runs, want 2: %v", kept, err)
	}
}

// postAttributeFixture reports a successful run of a string attribute's script
// through the mounted route and returns the HTTP status.
func postAttributeFixture(t *testing.T, f mountedReadinessPostgresFixture, entry protocol.ManagedScriptV3, started uint64, value string) int {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	zero := uint64(0)
	raw, err := protocol.EncodeManagedScriptResultV1(protocol.ManagedScriptResultV1{
		SchemaID: protocol.ManagedScriptResultV1SchemaID, InstanceID: f.instance.String(), DeviceID: f.device.String(), EffectiveRevision: 1,
		ScriptID: entry.ScriptID, ScriptRevision: entry.ScriptRevision, RunID: uuid.NewString(), Purpose: "attribute", StartedAt: started, DurationMilliseconds: 100,
		Outcome: protocol.ManagedScriptOutcomeV1{Kind: "exited", ExitCode: &zero}, Stdout: &protocol.ManagedScriptStreamV1{MaskedText: value}, Stderr: &protocol.ManagedScriptStreamV1{},
		Attribute: &protocol.ManagedScriptResultAttributeV1{DefinitionID: entry.Attribute.DefinitionID, ValueType: entry.Attribute.ValueType, Value: encoded},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, readinessOrigin+agentManagedScriptResultsPath, bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+f.bearer)
	response := httptest.NewRecorder()
	f.handler.ServeHTTP(response, request)
	return response.Code
}

// issueAttributeFixture seeds an older policy, signed age seconds ago, that carries
// the attribute's script.
func issueAttributeFixture(t *testing.T, f *mountedReadinessPostgresFixture, owner string, definition customattribute.Definition, age int64) (protocol.ManagedScriptV3, uint64) {
	t.Helper()
	var entry protocol.ManagedScriptV3
	var interval uint64
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT script_id::text,revision,interpreter,body,interval_seconds,timeout_milliseconds,output_bytes_per_stream FROM custom_attribute_scripts WHERE definition_id=$1`, definition.DefinitionID).Scan(&entry.ScriptID, &entry.ScriptRevision, &entry.Interpreter, &entry.Body, &interval, &entry.RunLimits.TimeoutMilliseconds, &entry.RunLimits.OutputBytesPerStream); err != nil {
		t.Fatal(err)
	}
	entry.SourceID, entry.Trigger, entry.Purpose, entry.ExecutionContext = entry.ScriptID, "assignment", "attribute", "daemon-non-root"
	entry.Schedule = protocol.ManagedScriptScheduleV1{Kind: "recurring", IntervalSeconds: &interval}
	entry.Attribute = &protocol.ManagedScriptAttributeV1{DefinitionID: definition.DefinitionID, ValueType: definition.ValueType}
	issued := issueOlderPolicy(t, f, owner, &entry, age)
	return entry, issued
}

// setPermitExpiry changes when the stored permit ends, as only a test can.
func setPermitExpiry(t *testing.T, f *mountedReadinessPostgresFixture, at uint64) {
	t.Helper()
	if tag, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE managed_script_permits SET expires_at=to_timestamp($2::bigint) WHERE device_id=$1`, f.device, at); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("set the permit expiry: %v", err)
	}
}

// issueOlderPolicy seeds a policy from before the switch, signed age seconds ago,
// which carried entry. It writes as the application role, not through a test
// shortcut in ingress, and returns the issue time. The entry lasts two hours.
func issueOlderPolicy(t *testing.T, f *mountedReadinessPostgresFixture, owner string, entry *protocol.ManagedScriptV3, age int64) uint64 {
	t.Helper()
	ctx, pool := t.Context(), f.h.ApplicationPool()
	one := func(query string, args ...any) {
		t.Helper()
		if tag, err := pool.Exec(ctx, query, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("seed attribute issuance: %v", err)
		}
	}
	caps := []string{"local-homebrew-writes-reader/v1", "managed-scripts-reader/v3", "upgrade-safety-reader/v1", "version-ceilings-enforcement/v1", "version-locking-visibility/v1"}
	set, err := deviceauthv2.ReaderCapabilitySetDigestV9(caps)
	if err != nil {
		t.Fatal(err)
	}
	challenge, session := uuid.New(), uuid.New()
	material := sha256.Sum256(session[:])
	digest := sha256.Sum256(material[:])
	f.bearer = base64.RawURLEncoding.EncodeToString(material[:])
	one(`INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,reader_capabilities,purpose,status,issued_at,expires_at,consumed_at)
		SELECT $1,device_id,id,sha256(uuid_send($1)),sha256(uuid_send(id)),$3,'device-session','consumed',now(),now()+interval '1 minute',now() FROM device_keys WHERE device_id=$2`, challenge, f.device, caps)
	one(`INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,reader_capabilities,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		SELECT $1,device_id,key_id,id,reader_capabilities,$3,'active',now(),now(),now()+interval '1 hour',now()+interval '2 hours' FROM device_authentication_challenges WHERE id=$2`, session, challenge, digest[:])
	one(`UPDATE managed_script_readiness SET inspection_digest=sha256('fixture'::bytea) WHERE device_id=$1`, f.device)
	one(`UPDATE managed_script_readiness SET inspection_digest=NULL,publication_id=gen_random_uuid(),first_acknowledged_at=now() WHERE device_id=$1`, f.device)
	const lifetimeSeconds = 7200
	// A queued script's temporary live permit must end within its request.
	// Use the stored deadline as the clock for the synthetic older policy too.
	var issued uint64
	if err := pool.QueryRow(ctx, `SELECT floor(extract(epoch FROM COALESCE(
		(SELECT expires_at FROM managed_script_run_requests WHERE id=$2 AND $3<>'assignment'),
		now()+$4::bigint*interval '1 second')))::bigint-$4::bigint-$1::bigint`,
		age, entry.ScriptID, entry.Trigger, lifetimeSeconds).Scan(&issued); err != nil {
		t.Fatal(err)
	}
	entry.ExpiresAt = issued + lifetimeSeconds
	section := protocol.EffectivePolicySectionV2{Admission: "open", Allowed: []string{}, Required: []string{}, Prohibited: []string{}}
	bundle := protocol.EffectivePolicyBundleV11{SchemaID: protocol.EffectivePolicySchemaIDV11, ProtocolVersion: 11, InstanceID: f.instance.String(), DeviceID: f.device.String(), BaselineRevision: 1, EffectiveRevision: 1, SigningKeyEpoch: 1, IssuedAt: issued,
		Payload: protocol.EffectivePolicyPayloadV11{SchemaRevision: protocol.EffectivePolicyPayloadSchemaRevisionV11, Formulae: section, Casks: section, ManagedScripts: []protocol.ManagedScriptV3{*entry}}}
	payload, err := protocol.CanonicalizeEffectivePolicyPayloadV11(bundle.Payload)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(payload)
	bundle.CanonicalPayloadLength, bundle.CanonicalPayloadSHA256 = uint64(len(payload)), base64.RawURLEncoding.EncodeToString(hash[:])
	transport, pub, envelope := signAttributeFixture(t, bundle, caps)
	one(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) VALUES(1,$1,$2,sha256($2),1,decode(repeat('03',12),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',16),'hex'),'active',now())`, f.instance, pub)
	one(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES(gen_random_uuid(),1,$1,now(),1,'{}',sha256('{}'::bytea))`, owner)
	one(`UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)
	one(`INSERT INTO policy_device_heads(device_id,highest_effective_revision) VALUES($1,1)`, f.device)
	one(`INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest,reader_capability_set_digest) VALUES($1,1,1,1,to_timestamp($2::bigint),$3,$4,$5,sha256($5),decode($6,'hex'))`, f.device, issued, hash[:], envelope, transport, set)
	one(`INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES($1,1,1,now())`, f.device)
	one(`INSERT INTO policy_reader_issuances(device_id,effective_revision,session_id,instance_id,tier) VALUES($1,1,$2,$3,'scripts')`, f.device, session, f.instance)
	purpose, definition, valueType := "library", (*string)(nil), (*string)(nil)
	if entry.Attribute != nil {
		purpose, definition, valueType = "attribute", &entry.Attribute.DefinitionID, &entry.Attribute.ValueType
	}
	// A permit is only ever stored before it expires, so an old one is moved back
	// to the expiry it was signed with.
	one(`INSERT INTO managed_script_permits(device_id,effective_revision,script_id,source_id,script_revision,purpose,trigger_kind,interval_seconds,expires_at,definition_id,value_type) VALUES($1,1,$2,$3,1,$4,$5,$6,to_timestamp($7::bigint+$10::bigint),$8,$9)`, f.device, entry.ScriptID, entry.SourceID, purpose, entry.Trigger, entry.Schedule.IntervalSeconds, entry.ExpiresAt, definition, valueType, age)
	setPermitExpiry(t, f, entry.ExpiresAt)
	return issued
}

func signAttributeFixture(t *testing.T, bundle protocol.EffectivePolicyBundleV11, caps []string) ([]byte, []byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	frame, err := protocol.BuildEffectivePolicySignedBytesV11(bundle, caps)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(frame)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	n := key.Curve.Params().N
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		s.Sub(n, s)
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: 1, Signature: base64.RawURLEncoding.EncodeToString(sig[:])}}
	transport, err := protocol.EncodeEffectivePolicyTransportV11(bundle, caps)
	if err != nil {
		t.Fatal(err)
	}
	_, id, err := protocol.AuthenticateEffectivePolicyV11(transport, caps, protocol.ActiveEffectivePolicyTrust{InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, SigningKeyEpoch: 1, PublicKey: base64.RawURLEncoding.EncodeToString(pub)}, bundle.IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := base64.RawURLEncoding.DecodeString(id.AuthenticatedEnvelopeDigest)
	if err != nil {
		t.Fatal(err)
	}
	return transport, pub, envelope
}
