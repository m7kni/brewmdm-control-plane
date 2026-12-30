package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/scriptwork"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// runnerStatus is the frame of a runner's report. A ready runner must also name
// its policy key, which reportKey adds.
const runnerStatus = `{"schemaVersion":1,"runnerVersion":"0.9.0","trustState":"ready","issuedAtFloor":0,"waiting":[],"droppedResults":0}`

// workMac is one synthetic Mac with its own session.
type workMac struct{ id, token, keyDigest string }

// scriptWorkFixture mounts the device routes of script work. mac is in the group
// that scripts are assigned to and other is not.
type scriptWorkFixture struct {
	versionLockReaderHTTPFixture
	group       string
	signer      *policy.Service
	root        protocol.PolicyRootV1
	mac, other  workMac
	names       int
	emails      workEmails
	logs        bytes.Buffer
	pollContext func(context.Context) context.Context
}

// workEmails stands in for key custody, by contact ID.
type workEmails map[string]string

func (emails workEmails) OpenEmailIdentity(_ context.Context, id string, _ brewcrypto.SealedEmailIdentity) ([]byte, error) {
	email, held := emails[id]
	if !held {
		return nil, errors.New("contact unavailable")
	}
	return []byte(email), nil
}

func newScriptWorkFixture(t *testing.T) *scriptWorkFixture {
	t.Helper()
	f := &scriptWorkFixture{versionLockReaderHTTPFixture: newVersionLockReaderHTTPFixture(t), group: uuid.NewString(), emails: workEmails{}}
	_, signer := mountScriptPolicyService(t, f.versionLockReaderHTTPFixture)
	f.signer = signer
	f.mount(t, signer)
	f.together(t, func(exec func(string, ...any)) {
		exec(`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Work group',1,$2,now(),now())`, f.group, f.owner.UserID)
		exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Work group',sha256(uuid_send($2::uuid)),$3,now())`, f.group, f.deviceID, f.owner.UserID)
		exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, f.group, f.deviceID)
	})
	f.mac = workMac{id: f.deviceID, token: f.session(t, "script-work", "", []string{"upgrade-safety-reader/v1"})}
	f.other = f.enrol(t)
	var digest []byte
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT sha256(public_key) FROM device_keys WHERE id=$1`, f.keyID).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	f.mac.keyDigest = base64.RawURLEncoding.EncodeToString(digest)
	response := f.send(t, http.MethodGet, agentPolicyRootPath, "", nil, http.StatusOK)
	root, err := protocol.DecodePolicyRootV1(response.Body.Bytes())
	if err != nil {
		t.Fatalf("policy root: %v", err)
	}
	f.root = root
	return f
}

func (f *scriptWorkFixture) mount(t *testing.T, signer *policy.Service) {
	t.Helper()
	app := f.h.ApplicationPool()
	if err := MountAgentScriptWorkRoutes(f.router, &AgentScriptWorkRoutesConfig{
		Authority: NewAgentSessionAuthorizer(app), Root: signer, Service: scriptwork.NewService(app, signer).WithEmailOpener(f.emails),
	}); err != nil {
		t.Fatal(err)
	}
}

func (f *scriptWorkFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(t.Context(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

// together runs statements in one transaction, for rows that refer to each other.
func (f *scriptWorkFixture) together(t *testing.T, run func(exec func(string, ...any))) {
	t.Helper()
	tx, err := f.h.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	run(func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	})
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (f *scriptWorkFixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var found int
	if err := f.h.MigrationPool().QueryRow(t.Context(), sql, args...).Scan(&found); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return found
}

// enrol adds another Mac with a live session.
func (f *scriptWorkFixture) enrol(t *testing.T) workMac {
	t.Helper()
	device, key, challenge := uuid.New(), uuid.New(), uuid.New()
	public, secret := make([]byte, 65), make([]byte, 32)
	for _, random := range [][]byte{public, secret} {
		if _, err := rand.Read(random); err != nil {
			t.Fatal(err)
		}
	}
	f.exec(t, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
		VALUES ($1,$3,'test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, device, f.owner.UserID, "Other Mac "+device.String())
	f.exec(t, `INSERT INTO device_keys (id,device_id,generation,public_key,status,created_at) VALUES ($1,$2,1,$3,'active',clock_timestamp())`, key, device, public)
	f.exec(t, `INSERT INTO device_authentication_challenges (id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)
		VALUES ($1,$2,$3,sha256(uuid_send($1)),sha256(uuid_send($3)),'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp())`, challenge, device, key)
	digest, keyDigest := sha256.Sum256(secret), sha256.Sum256(public)
	f.exec(t, `INSERT INTO device_sessions (id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
		VALUES (gen_random_uuid(),$1,$2,$3,$4,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, device, key, challenge, digest[:])
	return workMac{id: device.String(), token: base64.RawURLEncoding.EncodeToString(secret), keyDigest: base64.RawURLEncoding.EncodeToString(keyDigest[:])}
}

// useDeliveryFixture gives work checks a test-owned budget. Install it on the
// first poll so a test that makes none need not show a check.
func (f *scriptWorkFixture) useDeliveryFixture(t *testing.T) {
	t.Helper()
	if f.pollContext == nil {
		delivery := sync.OnceValue(func() func(context.Context) context.Context { return auth.NewDeliveryFixture(t) })
		f.pollContext = func(ctx context.Context) context.Context { return delivery()(ctx) }
	}
}

func (f *scriptWorkFixture) send(t *testing.T, method, path, token string, body []byte, want int, ifNoneMatch ...string) *httptest.ResponseRecorder {
	t.Helper()
	ctx := obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&f.logs, nil)))
	route, _, _ := strings.Cut(path, "?")
	if f.pollContext != nil && route == agentScriptWorkPath {
		ctx = f.pollContext(ctx)
	}
	request := httptest.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	if body == nil {
		request.Body = http.NoBody
	} else {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	for _, tag := range ifNoneMatch {
		request.Header.Set("If-None-Match", tag)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	if response.Code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, response.Code, response.Body, want)
	}
	return response
}

// work fetches the document as the Mac does and checks it with the Mac's own
// key and the server key that the public route returned.
func (f *scriptWorkFixture) work(t *testing.T, mac workMac) (protocol.ScriptWorkPayloadV1, string) {
	t.Helper()
	return f.workAfter(t, mac, "")
}

func (f *scriptWorkFixture) workAfter(t *testing.T, mac workMac, query string) (protocol.ScriptWorkPayloadV1, string) {
	t.Helper()
	response := f.send(t, http.MethodGet, agentScriptWorkPath+query, mac.token, nil, http.StatusOK)
	authentic, err := protocol.AuthenticateScriptWorkV1(response.Body.Bytes(), protocol.ScriptWorkTrustV1{
		InstanceID: f.root.InstanceID, SigningKeyEpoch: f.root.SigningKeyEpoch, PublicKey: f.root.PublicKey, DeviceKeySHA256: mac.keyDigest,
	}, uint64(time.Now().UnixMilli())) // #nosec G115 -- contemporary fixture time.
	if err != nil {
		t.Fatalf("the Mac refuses its document: %v", err)
	}
	if tag := response.Header().Get("ETag"); tag != strconv.Quote(authentic.PayloadSHA256) {
		t.Fatalf("ETag %s does not name the payload %s", tag, authentic.PayloadSHA256)
	}
	return authentic.Payload, response.Header().Get("ETag")
}

// reportRunner is a ready runner that holds the server's key.
func (f *scriptWorkFixture) reportRunner(t *testing.T, mac workMac) {
	t.Helper()
	f.reportKey(t, mac, f.root.SigningKeyEpoch, keyFingerprint(t, f.root))
}

// reportKey is a ready runner that says which policy key it holds.
func (f *scriptWorkFixture) reportKey(t *testing.T, mac workMac, epoch uint64, fingerprint string) {
	t.Helper()
	f.reportTrust(t, mac, fmt.Sprintf(`"trustState":"ready","keyEpoch":%d,"keyFingerprint":%q,"pinned":false`, epoch, fingerprint))
}

// reportNoKey is a runner that has no policy key yet, so it is not ready.
func (f *scriptWorkFixture) reportNoKey(t *testing.T, mac workMac) {
	t.Helper()
	f.reportTrust(t, mac, `"trustState":"server-address-missing"`)
}

func (f *scriptWorkFixture) reportTrust(t *testing.T, mac workMac, trust string) {
	t.Helper()
	status := strings.Replace(runnerStatus, `"trustState":"ready"`, trust, 1)
	f.send(t, http.MethodPut, agentScriptWorkStatusPath, mac.token, []byte(status), http.StatusNoContent)
}

// nextMinute moves the last signing back, so that the next fetch may sign again.
func (f *scriptWorkFixture) nextMinute(t *testing.T) {
	t.Helper()
	f.exec(t, `UPDATE script_work_documents SET signed_at=signed_at-interval '1 minute' WHERE superseded_at IS NULL`)
}

type scriptSeed struct {
	context           string
	unapproved        bool
	interval, retries int
	body              string
	unassigned        bool
	parameters        string // JSON; a typed PARAM_MODE when empty
}

// script writes a library script directly, so that a test can also seed what the
// console refuses: a missing approval or a retired context.
func (f *scriptWorkFixture) script(t *testing.T, seed scriptSeed) string {
	t.Helper()
	f.names++
	id := uuid.NewString()
	if seed.context == "" {
		seed.context = "root"
	}
	if seed.body == "" {
		seed.body = "echo fixture"
	}
	if seed.parameters == "" {
		seed.parameters = typedParameters
	}
	f.together(t, func(exec func(string, ...any)) {
		exec(`INSERT INTO managed_scripts(id,name,created_by_user_id,created_at,latest_revision) VALUES($1,$2,$3,now(),1)`, id, "Script "+strconv.Itoa(f.names), f.owner.UserID)
		f.revisionWith(exec, id, 1, seed.context, seed.body, seed.parameters)
	})
	if seed.unassigned {
		return id
	}
	f.useDeliveryFixture(t)
	frequency, interval, approved := "once", (*int)(nil), new(int64)
	if seed.interval > 0 {
		frequency, interval = "recurring", &seed.interval
	}
	if *approved = 1; seed.unapproved {
		approved = nil
	}
	f.exec(t, `INSERT INTO managed_script_assignments(id,script_id,group_id,frequency,interval_seconds,retry_count,assigned_by_user_id,assigned_at,approved_revision) VALUES(gen_random_uuid(),$1,$2,$3,$4,$5,$6,now(),$7)`,
		id, f.group, frequency, interval, seed.retries, f.owner.UserID, approved)
	return id
}

const typedParameters = `[{"name":"PARAM_MODE","value":"it's $(fast)"}]`

func (f *scriptWorkFixture) revision(exec func(string, ...any), script string, revision int, context, body string) {
	f.revisionWith(exec, script, revision, context, body, typedParameters)
}

func (f *scriptWorkFixture) revisionWith(exec func(string, ...any), script string, revision int, context, body, parameters string) {
	exec(`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
		VALUES($1,$2,'bash',$3,$4,$6::text::jsonb,10000,4096,$5,now())`, script, revision, context, body, f.owner.UserID, parameters)
	exec(`UPDATE managed_scripts SET latest_revision=$2 WHERE id=$1`, script, revision)
}

func (f *scriptWorkFixture) runNow(t *testing.T, script, device string) string {
	t.Helper()
	id := uuid.NewString()
	f.exec(t, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_by_user_id,requested_at,expires_at) VALUES($1,$2,1,$3,'run-now',$4,now(),now()+interval '1 hour')`, id, script, device, f.owner.UserID)
	return id
}

func workIDs(payload protocol.ScriptWorkPayloadV1) []string {
	ids := make([]string, 0, len(payload.Entries))
	for _, entry := range payload.Entries {
		ids = append(ids, entry.EntryID)
	}
	return ids
}

func workEntry(t *testing.T, payload protocol.ScriptWorkPayloadV1, id string) protocol.ScriptWorkEntryV1 {
	t.Helper()
	index := slices.IndexFunc(payload.Entries, func(entry protocol.ScriptWorkEntryV1) bool { return entry.EntryID == id })
	if index < 0 {
		t.Fatalf("entry %s is not in the document", id)
	}
	return payload.Entries[index]
}

// runOf answers one entry as the runner would, one second into the document.
func runOf(payload protocol.ScriptWorkPayloadV1, entry protocol.ScriptWorkEntryV1, exit uint64) protocol.ScriptWorkRunV1 {
	at := payload.IssuedAt
	return protocol.ScriptWorkRunV1{SchemaVersion: 1, RunID: uuid.NewString(), InstanceID: payload.InstanceID, DeviceKeySHA256: payload.DeviceKeySHA256, IssuedAt: payload.IssuedAt,
		EntryID: entry.EntryID, ScriptID: entry.ScriptID, Revision: entry.Revision, Purpose: entry.Purpose, Trigger: entry.Trigger, RunAs: entry.RunAs,
		StartedAt: &at, FinishedAt: &at, Outcome: "exited", ExitCode: &exit, Stdout: "masked output"}
}

func (f *scriptWorkFixture) report(t *testing.T, mac workMac, run protocol.ScriptWorkRunV1, want int) string {
	t.Helper()
	raw, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	response := f.send(t, http.MethodPost, agentScriptWorkRunsPath, mac.token, raw, want)
	if strings.Contains(response.Body.String(), "masked output") {
		t.Fatal("the answer repeats script output")
	}
	if want != http.StatusOK {
		return ""
	}
	var reply struct{ RunID, Status string }
	if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil || reply.RunID != run.RunID {
		t.Fatalf("receipt %s: %v", response.Body, err)
	}
	return reply.Status
}

func TestScriptWorkSignsOnlyApprovedLatestRevisions(t *testing.T) {
	f := newScriptWorkFixture(t)
	once := f.script(t, scriptSeed{})
	recurring := f.script(t, scriptSeed{context: "signed-in-user", interval: 3600})
	unapproved := f.script(t, scriptSeed{unapproved: true, retries: 1})
	newer := f.script(t, scriptSeed{})
	f.together(t, func(exec func(string, ...any)) { f.revision(exec, newer, 2, "root", "echo second") })
	f.script(t, scriptSeed{context: "daemon-non-root"})
	f.script(t, scriptSeed{context: "coordinator-root"})
	asked := f.script(t, scriptSeed{unassigned: true})
	request := f.runNow(t, asked, f.mac.id)
	// A Run now is its own approval, whoever the script runs as.
	userRequest := f.runNow(t, f.script(t, scriptSeed{context: "signed-in-user", unassigned: true}), f.mac.id)
	// An older signed-in-user revision has no approval left, so it stays asleep.
	f.script(t, scriptSeed{context: "signed-in-user", unassigned: true})
	// Delivery checks a request again, however it came to be open.
	f.runNow(t, newer, f.mac.id)
	archived := f.script(t, scriptSeed{unassigned: true})
	f.runNow(t, archived, f.mac.id)
	f.exec(t, `UPDATE managed_scripts SET archived_at=now() WHERE id=$1`, archived)
	for _, script := range []string{unapproved, newer, archived} {
		f.exec(t, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_at,expires_at) VALUES(gen_random_uuid(),$1,1,$2,'retry',now(),now()+interval '1 hour')`, script, f.mac.id)
	}
	// The runner refuses a byte order mark, so a script stored with one is left out alone.
	f.script(t, scriptSeed{body: "\ufeffecho marked"})

	attributes := customattribute.NewService(f.h.ApplicationPool())
	chosen := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Cycle count", ValueType: "integer", Script: &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo 17", IntervalSeconds: 3600}}
	unset := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Other count", ValueType: "integer", Script: &customattribute.Script{Interpreter: "zsh", Body: "echo 42", IntervalSeconds: 3600}}
	if _, err := attributes.Create(t.Context(), f.owner, 0, []customattribute.Definition{chosen, unset}); err != nil {
		t.Fatal(err)
	}

	// An agent that has not reported a runner gets nothing, and nothing is signed.
	f.send(t, http.MethodGet, agentScriptWorkPath, f.mac.token, nil, http.StatusNoContent)
	if signed := f.count(t, `SELECT count(*) FROM script_work_documents`); signed != 0 {
		t.Fatalf("signed %d documents for an agent with no runner", signed)
	}
	f.reportRunner(t, f.mac)
	payload, _ := f.work(t, f.mac)
	var attribute string
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT script_id::text FROM custom_attribute_scripts WHERE definition_id=$1`, chosen.DefinitionID).Scan(&attribute); err != nil {
		t.Fatal(err)
	}
	want := []string{once, recurring, request, userRequest, attribute}
	slices.Sort(want)
	if got := workIDs(payload); !slices.Equal(got, want) {
		t.Fatalf("signed entries %v, want %v", got, want)
	}
	entry := workEntry(t, payload, once)
	if entry.RunAs != "root" || entry.Schedule.Kind != "once" || entry.Trigger != "assignment" || entry.Body != "echo fixture" || entry.NotAfter != payload.ExpiresAt ||
		!slices.Equal(entry.Parameters, []protocol.ScriptWorkParameterV1{{Name: "PARAM_MODE", Value: "it's $(fast)"}}) {
		t.Fatalf("once-only entry = %+v", entry)
	}
	if entry := workEntry(t, payload, recurring); entry.RunAs != "signed-in-user" || entry.Schedule.IntervalSeconds == nil || *entry.Schedule.IntervalSeconds != 3600 {
		t.Fatalf("recurring entry = %+v", entry)
	}
	if entry := workEntry(t, payload, request); entry.ScriptID != asked || entry.Trigger != "run-now" || entry.NotAfter >= payload.ExpiresAt {
		t.Fatalf("run-now entry = %+v", entry)
	}
	if entry := workEntry(t, payload, attribute); entry.Purpose != "attribute" || entry.Attribute == nil || entry.Attribute.DefinitionID != chosen.DefinitionID {
		t.Fatalf("attribute entry = %+v", entry)
	}

	// The other Mac is in no group: its own session gets no work.
	f.reportRunner(t, f.other)
	others, _ := f.work(t, f.other)
	if got := workIDs(others); !slices.Equal(got, []string{attribute}) {
		t.Fatalf("another Mac's entries = %v, want the fleet-wide attribute only", got)
	}
	f.send(t, http.MethodGet, agentScriptWorkPath, "", nil, http.StatusUnauthorized)

	// Approving the script puts it in the next document, and withdrawing takes it out.
	f.exec(t, `UPDATE managed_script_assignments SET approved_revision=1 WHERE script_id=$1`, unapproved)
	f.exec(t, `UPDATE managed_script_assignments SET removed_at=now() WHERE script_id=$1`, once)
	f.nextMinute(t)
	next, _ := f.work(t, f.mac)
	if ids := workIDs(next); slices.Contains(ids, once) || !slices.Contains(ids, unapproved) || next.IssuedAt <= payload.IssuedAt {
		t.Fatalf("next document = %v issued %d after %d", ids, next.IssuedAt, payload.IssuedAt)
	}
	if held := f.count(t, `SELECT count(*) FROM script_work_documents WHERE device_id=$1 AND (payload IS NOT NULL OR signature IS NOT NULL)`, f.mac.id); held != 1 {
		t.Fatalf("%d documents keep their script text, want 1", held)
	}
	// The last withdrawal signs an empty document, so the Mac drops what it has.
	f.exec(t, `UPDATE managed_script_assignments SET removed_at=now() WHERE removed_at IS NULL`)
	f.exec(t, `UPDATE managed_script_run_requests SET completed_at=now()`)
	f.exec(t, `UPDATE custom_attribute_scripts SET run_as=NULL`)
	f.nextMinute(t)
	if empty, _ := f.work(t, f.mac); len(empty.Entries) != 0 {
		t.Fatalf("withdrawn scripts are still signed: %v", workIDs(empty))
	}
}

func TestScriptWorkSigningTimes(t *testing.T) {
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	// A Mac that never had work gets no document at all.
	f.send(t, http.MethodGet, agentScriptWorkPath, f.mac.token, nil, http.StatusNoContent)
	f.script(t, scriptSeed{interval: 3600})
	first, tag := f.work(t, f.mac)
	if response := f.send(t, http.MethodGet, agentScriptWorkPath, f.mac.token, nil, http.StatusNotModified, tag); response.Body.Len() != 0 {
		t.Fatal("304 has a body")
	}
	after := func(at uint64) string { return "?after=" + strconv.FormatUint(at, 10) }
	same := func(why string, query string) {
		t.Helper()
		if again, _ := f.workAfter(t, f.mac, query); again.IssuedAt != first.IssuedAt {
			t.Fatalf("%s signed a new document", why)
		}
	}
	// A change, or a later time on the Mac, waits for the minute to pass.
	added := f.script(t, scriptSeed{interval: 3600})
	same("a change inside a minute", "")
	same("a later issue time inside a minute", after(first.IssuedAt+1000))
	f.nextMinute(t)
	second, _ := f.work(t, f.mac)
	if !slices.Contains(workIDs(second), added) {
		t.Fatal("a changed set was not signed after a minute")
	}
	first = second
	// A withdrawal does not wait for the minute, and a reported one-off run is
	// not a withdrawal.
	once := f.script(t, scriptSeed{})
	f.nextMinute(t)
	first, _ = f.work(t, f.mac)
	f.report(t, f.mac, runOf(first, workEntry(t, first, once), 0), http.StatusOK)
	same("a reported one-off run", "")
	f.exec(t, `UPDATE managed_script_assignments SET removed_at=now() WHERE script_id=$1`, added)
	left, _ := f.work(t, f.mac)
	if left.IssuedAt <= first.IssuedAt || slices.Contains(workIDs(left), added) {
		t.Fatalf("a script withdrawn within a minute is still offered: %v", workIDs(left))
	}
	first = left
	f.nextMinute(t)
	same("an unchanged set", "")
	same("the Mac's own issue time", after(first.IssuedAt))
	third, _ := f.workAfter(t, f.mac, after(first.IssuedAt+1000))
	if third.IssuedAt <= first.IssuedAt+1000 {
		t.Fatalf("issued %d, which the Mac refuses after %d", third.IssuedAt, first.IssuedAt+1000)
	}
	first = third
	f.exec(t, `UPDATE script_work_documents SET signed_at=signed_at-interval '12 hours' WHERE superseded_at IS NULL`)
	if fourth, _ := f.work(t, f.mac); fourth.IssuedAt <= first.IssuedAt {
		t.Fatal("a half-used document was not renewed")
	}
	ahead := uint64(time.Now().Add(6 * time.Minute).UnixMilli()) // #nosec G115 -- contemporary fixture time.
	f.send(t, http.MethodGet, agentScriptWorkPath+after(ahead), f.mac.token, nil, http.StatusUnprocessableEntity)
	for _, query := range []string{"?after=", "?after=-1", "?after=01", "?after=1&after=2", "?before=1", "?"} {
		f.send(t, http.MethodGet, agentScriptWorkPath+query, f.mac.token, nil, http.StatusBadRequest)
	}
}

// A full document takes one-off runs first and records what it left out. Each
// report then lets the scripts that waited longest in.
func TestScriptWorkFullDocumentRotates(t *testing.T) {
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	scripts := make([]string, 0, protocol.ScriptWorkV1LibraryEntries+1)
	for range protocol.ScriptWorkV1LibraryEntries + 1 {
		scripts = append(scripts, f.script(t, scriptSeed{interval: 3600}))
	}
	slices.Sort(scripts)
	leftOut := func() []string {
		t.Helper()
		var ids []string
		if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT left_out::text[] FROM script_work_documents WHERE device_id=$1 AND superseded_at IS NULL`, f.mac.id).Scan(&ids); err != nil {
			t.Fatal(err)
		}
		return ids
	}
	last := len(scripts) - 1
	first, _ := f.work(t, f.mac)
	if !slices.Equal(workIDs(first), scripts[:last]) || !slices.Equal(leftOut(), scripts[last:]) {
		t.Fatalf("first document = %v, left out %v", workIDs(first), leftOut())
	}
	if status := f.report(t, f.mac, runOf(first, workEntry(t, first, scripts[0]), 0), http.StatusOK); status != scriptwork.StatusRecorded {
		t.Fatalf("report was %s", status)
	}
	request := f.runNow(t, f.script(t, scriptSeed{unassigned: true}), f.mac.id)
	f.nextMinute(t)
	second, _ := f.work(t, f.mac)
	ids := workIDs(second)
	// The request and the scripts that never reported come first. With one place
	// fewer, the last of those waits beside the script that has just run.
	if !slices.Contains(ids, request) || slices.Contains(ids, scripts[0]) || !slices.Equal(leftOut(), []string{scripts[0], scripts[last]}) {
		t.Fatalf("second document = %v, left out %v", ids, leftOut())
	}

	// Sixteen of the largest bodies are more than a document's bytes.
	f.exec(t, `ALTER TABLE managed_script_revisions DROP CONSTRAINT managed_script_revisions_body_check`)
	f.exec(t, `UPDATE managed_script_assignments SET removed_at=now()`)
	f.exec(t, `UPDATE managed_script_run_requests SET completed_at=now()`)
	large := strings.Repeat("#", int(protocol.ScriptWorkV1LibraryBodyBytes))
	for range protocol.ScriptWorkV1LibraryEntries {
		f.script(t, scriptSeed{interval: 3600, body: large})
	}
	tooLarge := f.script(t, scriptSeed{interval: 3600, body: large + "#"})
	f.nextMinute(t)
	full, _ := f.work(t, f.mac)
	if waiting := leftOut(); len(full.Entries) != int(protocol.ScriptWorkV1LibraryEntries)-1 || len(waiting) != 2 || !slices.Contains(waiting, tooLarge) {
		t.Fatalf("%d large entries fit, left out %v", len(full.Entries), waiting)
	}
}

func TestScriptWorkRecordsRuns(t *testing.T) {
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	f.reportRunner(t, f.other)
	once, retried, asked := f.script(t, scriptSeed{}), f.script(t, scriptSeed{retries: 1}), f.script(t, scriptSeed{unassigned: true})
	recurring := f.script(t, scriptSeed{interval: 3600})
	request := f.runNow(t, asked, f.mac.id)
	payload, _ := f.work(t, f.mac)
	// The signed revision allows 4096 bytes a stream. A later one that allows
	// more does not widen it.
	f.together(t, func(exec func(string, ...any)) {
		exec(`INSERT INTO managed_script_revisions(script_id,revision,interpreter,execution_context,body,parameters,timeout_milliseconds,output_bytes_per_stream,created_by_user_id,created_at)
			SELECT script_id,2,interpreter,execution_context,body,parameters,timeout_milliseconds,8192,created_by_user_id,now() FROM managed_script_revisions WHERE script_id=$1`, once)
		exec(`UPDATE managed_scripts SET latest_revision=2 WHERE id=$1`, once)
	})

	run := runOf(payload, workEntry(t, payload, once), 0)
	run.Stdout = "masked output\x00 with NUL"
	for name, change := range map[string]func(*protocol.ScriptWorkRunV1){
		"another document": func(r *protocol.ScriptWorkRunV1) { r.IssuedAt-- },
		"another entry":    func(r *protocol.ScriptWorkRunV1) { r.EntryID, r.ScriptID = uuid.NewString(), r.EntryID },
		"another revision": func(r *protocol.ScriptWorkRunV1) { r.Revision++ },
		"another user":     func(r *protocol.ScriptWorkRunV1) { r.RunAs = "signed-in-user" },
		"another key":      func(r *protocol.ScriptWorkRunV1) { r.DeviceKeySHA256 = f.other.keyDigest },
		"another server":   func(r *protocol.ScriptWorkRunV1) { r.InstanceID = uuid.NewString() },
		"an early start": func(r *protocol.ScriptWorkRunV1) {
			at := payload.IssuedAt - protocol.ScriptWorkV1FutureSkewMilliseconds - 1
			r.StartedAt = &at
		},
		"a start after the expiry": func(r *protocol.ScriptWorkRunV1) {
			at := payload.ExpiresAt + 1
			r.StartedAt, r.FinishedAt = &at, &at
		},
		// The cap counts bytes, so 2049 characters of two bytes are too many.
		"output over the signed cap": func(r *protocol.ScriptWorkRunV1) { r.Stdout = strings.Repeat("\xc3\xa9", 2049) },
		"errors over the signed cap": func(r *protocol.ScriptWorkRunV1) { r.Stderr = strings.Repeat("a", 4097) },
	} {
		changed := run
		changed.RunID = uuid.NewString()
		change(&changed)
		if name == "another entry" {
			changed.Trigger = "run-now"
		}
		t.Log(name)
		f.report(t, f.mac, changed, http.StatusUnprocessableEntity)
	}
	// The other Mac's session cannot answer this Mac's document.
	f.report(t, f.other, run, http.StatusUnprocessableEntity)
	f.send(t, http.MethodPost, agentScriptWorkRunsPath, f.mac.token, []byte(`{"schemaVersion":1}`), http.StatusUnprocessableEntity)
	f.send(t, http.MethodPost, agentScriptWorkRunsPath, f.mac.token, bytes.Repeat([]byte(" "), int(protocol.ScriptWorkV1RunBytes)+1), http.StatusUnprocessableEntity)
	// A clock that runs ahead may be right later, so the Mac must keep the result.
	ahead, soon := run, uint64(time.Now().Add(time.Hour).UnixMilli()) // #nosec G115 -- contemporary fixture time.
	ahead.RunID, ahead.StartedAt, ahead.FinishedAt = uuid.NewString(), &soon, &soon
	f.report(t, f.mac, ahead, http.StatusServiceUnavailable)
	if stored := f.count(t, `SELECT count(*) FROM script_work_runs`); stored != 0 {
		t.Fatalf("%d refused runs were stored", stored)
	}

	if status := f.report(t, f.mac, run, http.StatusOK); status != scriptwork.StatusRecorded {
		t.Fatalf("first report was %s", status)
	}
	if status := f.report(t, f.mac, run, http.StatusOK); status != scriptwork.StatusReplayed {
		t.Fatalf("same report was %s", status)
	}
	changed := run
	changed.Stdout = "other output"
	f.report(t, f.mac, changed, http.StatusConflict)
	again := run
	again.RunID = uuid.NewString()
	f.report(t, f.mac, again, http.StatusUnprocessableEntity)
	// A recurring script may answer one document more than once, and each stream
	// may fill the cap.
	for range 2 {
		full := runOf(payload, workEntry(t, payload, recurring), 0)
		full.Stdout, full.Stderr = strings.Repeat("a", 4096), strings.Repeat("b", 4096)
		f.report(t, f.mac, full, http.StatusOK)
	}

	f.report(t, f.mac, runOf(payload, workEntry(t, payload, request), 0), http.StatusOK)
	if open := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE id=$1 AND completed_at IS NULL`, request); open != 0 {
		t.Fatal("a reported Run now is still open")
	}
	failed := runOf(payload, workEntry(t, payload, retried), 3)
	f.report(t, f.mac, failed, http.StatusOK)
	f.nextMinute(t)
	next, _ := f.work(t, f.mac)
	ids := workIDs(next)
	index := slices.IndexFunc(next.Entries, func(entry protocol.ScriptWorkEntryV1) bool {
		return entry.Trigger == "retry" && entry.ScriptID == retried
	})
	if index < 0 || slices.Contains(ids, once) || slices.Contains(ids, request) || slices.Contains(ids, retried) {
		t.Fatalf("after the reports the Mac still gets %v", ids)
	}
	// One retry is allowed, so a second failure queues no other.
	second := runOf(next, next.Entries[index], 3)
	second.Outcome, second.ExitCode = "interrupted", nil
	f.report(t, f.mac, second, http.StatusOK)
	if queued := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE script_id=$1`, retried); queued != 1 {
		t.Fatalf("%d retries were queued, want 1", queued)
	}

	history := managedscript.NewService(f.h.ApplicationPool())
	runs, err := history.Runs(t.Context(), f.owner, managedscript.RunFilter{ScriptID: retried, FailedOnly: true})
	if err != nil || len(runs) != 2 || runs[0].Outcome != "interrupted" || runs[1].ExitCode == nil || *runs[1].ExitCode != 3 {
		t.Fatalf("failed history = %+v, %v", runs, err)
	}
	// A run that never started took no time.
	unstarted := runOf(payload, workEntry(t, payload, recurring), 0)
	unstarted.Outcome, unstarted.ExitCode, unstarted.StartedAt, unstarted.FinishedAt, unstarted.Stdout = "not-started", nil, nil, nil, ""
	f.report(t, f.mac, unstarted, http.StatusOK)
	runs, err = history.Runs(t.Context(), f.owner, managedscript.RunFilter{ScriptID: recurring, FailedOnly: true})
	if err != nil || len(runs) != 1 || runs[0].Outcome != "not-started" || runs[0].DurationMilliseconds != 0 || !runs[0].EndedAt.Equal(runs[0].StartedAt) {
		t.Fatalf("history of a run that never started = %+v, %v", runs, err)
	}
	runs, err = history.Runs(t.Context(), f.owner, managedscript.RunFilter{ScriptID: once})
	if err != nil || len(runs) != 1 || runs[0].Stdout == nil || !strings.HasPrefix(runs[0].Stdout.Text, "masked output") || runs[0].Failed {
		t.Fatalf("history = %+v, %v", runs, err)
	}

	// A result is refused for good once the upload window after the expiry has
	// passed, and one just before that is still taken.
	accepted := time.Duration(protocol.ScriptWorkV1LifetimeMilliseconds+protocol.ScriptWorkV1ResultUploadMilliseconds) * time.Millisecond
	late := runOf(next, workEntry(t, next, recurring), 0)
	shift := func(age time.Duration) {
		t.Helper()
		f.exec(t, `UPDATE script_work_documents SET issued_at=to_timestamp($1::bigint/1000.0)-$2::interval, expires_at=to_timestamp($1::bigint/1000.0)-$2::interval+interval '24 hours' WHERE superseded_at IS NULL AND device_id=$3`,
			int64(next.IssuedAt), fmt.Sprintf("%d seconds", int64(age.Seconds())), f.mac.id) // #nosec G115 -- contemporary fixture time.
		late.IssuedAt = next.IssuedAt - uint64(age.Milliseconds()) // #nosec G115 -- a positive fixture age.
		at := late.IssuedAt
		late.StartedAt, late.FinishedAt = &at, &at
	}
	shift(accepted + time.Minute)
	f.report(t, f.mac, late, http.StatusUnprocessableEntity)
	shift(accepted - time.Minute)
	f.report(t, f.mac, late, http.StatusOK)
}

// A Mac's service account holds its session and can invent results, each with a
// new run ID. The server keeps what the runner's own schedule could produce and
// a small spare, and drops the rest for good.
func TestScriptWorkBoundsTheRunsOfAnEntry(t *testing.T) {
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	recurring, asked := f.script(t, scriptSeed{interval: 3600}), f.script(t, scriptSeed{unassigned: true})
	request := f.runNow(t, asked, f.mac.id)
	payload, _ := f.work(t, f.mac)
	unstarted := runOf(payload, workEntry(t, payload, request), 0)
	unstarted.Outcome, unstarted.ExitCode, unstarted.StartedAt, unstarted.FinishedAt, unstarted.Stdout = "not-started", nil, nil, nil, ""
	for range 3 {
		unstarted.RunID = uuid.NewString()
		f.report(t, f.mac, unstarted, http.StatusOK)
	}
	unstarted.RunID = uuid.NewString()
	f.report(t, f.mac, unstarted, http.StatusUnprocessableEntity)

	// The Mac was offline for a day and uploads every hourly run, newest first. An
	// administrator chose a longer interval meanwhile, which refuses none of them.
	const hour = uint64(time.Hour / time.Millisecond)
	f.exec(t, `UPDATE script_work_documents SET issued_at=issued_at-interval '23 hours',expires_at=expires_at-interval '23 hours'`)
	f.exec(t, `UPDATE script_work_entries SET not_after=not_after-interval '23 hours'`)
	f.exec(t, `UPDATE managed_script_assignments SET removed_at=now() WHERE script_id=$1`, recurring)
	f.exec(t, `INSERT INTO managed_script_assignments(id,script_id,group_id,frequency,interval_seconds,assigned_by_user_id,assigned_at,approved_revision) VALUES(gen_random_uuid(),$1,$2,'recurring',86400,$3,now(),1)`, recurring, f.group, f.owner.UserID)
	payload.IssuedAt -= 23 * hour
	started := func(at uint64) protocol.ScriptWorkRunV1 {
		run := runOf(payload, workEntry(t, payload, recurring), 0)
		run.StartedAt, run.FinishedAt = &at, &at
		return run
	}
	for i := range uint64(23) {
		f.report(t, f.mac, started(payload.IssuedAt+(22-i)*hour), http.StatusOK)
	}
	invented := payload.IssuedAt + 5*hour
	f.report(t, f.mac, started(invented), http.StatusOK)
	f.report(t, f.mac, started(invented), http.StatusOK)
	refused := started(invented)
	f.report(t, f.mac, refused, http.StatusUnprocessableEntity)
	f.report(t, f.mac, refused, http.StatusUnprocessableEntity)
	if stored := f.count(t, `SELECT count(*) FROM script_work_runs WHERE entry_id=$1`, recurring); stored != 25 {
		t.Fatalf("%d runs are stored, want 23 honest ones and 2 spare", stored)
	}

	// The Mac can ask for a new document at any time. That makes no more room.
	newer := func() {
		t.Helper()
		f.nextMinute(t)
		next, _ := f.workAfter(t, f.mac, "?after="+strconv.FormatUint(uint64(time.Now().UnixMilli()), 10)) // #nosec G115 -- contemporary fixture time.
		if next.IssuedAt <= payload.IssuedAt {
			t.Fatal("no new document was signed")
		}
		payload = next
		time.Sleep(10 * time.Millisecond) // The start must not be in the future.
	}
	for range 3 {
		newer()
		f.report(t, f.mac, started(payload.IssuedAt), http.StatusOK)
	}
	newer()
	f.report(t, f.mac, started(payload.IssuedAt), http.StatusUnprocessableEntity)
}

// One Mac stores no more in a day than its runner can hold. It must keep a result
// that would go over, because an honest one is good a day later.
func TestScriptWorkBoundsWhatAMacStoresInADay(t *testing.T) {
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	f.reportRunner(t, f.other)
	recurring, asked := f.script(t, scriptSeed{interval: 3600}), f.script(t, scriptSeed{unassigned: true})
	mine, theirs := f.runNow(t, asked, f.mac.id), f.runNow(t, asked, f.other.id)
	payload, _ := f.work(t, f.mac)
	first := runOf(payload, workEntry(t, payload, recurring), 0)
	f.report(t, f.mac, first, http.StatusOK)
	f.exec(t, `INSERT INTO script_work_runs(run_id,device_id,document_id,entry_id,script_id,script_revision,purpose,trigger_kind,run_as,spent,outcome,exit_code,
			started_at,finished_at,may_still_be_running,stdout_text,stdout_truncated,stderr_text,stderr_truncated,record,record_digest,received_at)
		SELECT gen_random_uuid(),device_id,document_id,entry_id,script_id,script_revision,purpose,trigger_kind,run_as,spent,outcome,exit_code,
			started_at,finished_at,may_still_be_running,stdout_text,stdout_truncated,stderr_text,stderr_truncated,convert_to(repeat(' ',$1),'UTF8'),record_digest,received_at
		FROM script_work_runs,generate_series(1,256)`, int(protocol.ScriptWorkV1RunBytes))

	over := runOf(payload, workEntry(t, payload, mine), 0)
	f.report(t, f.mac, over, http.StatusTooManyRequests)
	if open := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE id=$1 AND completed_at IS NULL`, mine); open != 1 {
		t.Fatal("a result that was not stored closed its request")
	}
	if status := f.report(t, f.mac, first, http.StatusOK); status != scriptwork.StatusReplayed {
		t.Fatalf("a stored run sent again was %s", status)
	}
	others, _ := f.work(t, f.other)
	f.report(t, f.other, runOf(others, workEntry(t, others, theirs), 0), http.StatusOK)

	f.exec(t, `UPDATE script_work_runs SET received_at=received_at-interval '25 hours' WHERE device_id=$1`, f.mac.id)
	f.report(t, f.mac, over, http.StatusOK)
}

// Scripts go to Macs only. A Linux device takes neither a group's script nor a
// fleet-wide attribute script, even if it reports a runner.
func TestScriptWorkSkipsALinuxDevice(t *testing.T) {
	f := newScriptWorkFixture(t)
	f.script(t, scriptSeed{interval: 3600})
	definition := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Cycle count", ValueType: "integer", Script: &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo 17", IntervalSeconds: 3600}}
	if _, err := customattribute.NewService(f.h.ApplicationPool()).Create(t.Context(), f.owner, 0, []customattribute.Definition{definition}); err != nil {
		t.Fatal(err)
	}
	f.reportRunner(t, f.mac)
	if payload, _ := f.work(t, f.mac); len(payload.Entries) != 2 {
		t.Fatalf("a Mac has %v, want both scripts", workIDs(payload))
	}
	if _, err := f.h.AdminPool().Exec(t.Context(), `UPDATE managed_endpoints SET platform='linux',homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, f.mac.id); err != nil {
		t.Fatal(err)
	}
	if payload, _ := f.work(t, f.mac); len(payload.Entries) != 0 {
		t.Fatalf("a Linux device has %v, want no scripts", workIDs(payload))
	}
}

// A Run now or a retry may not start after the time its signed entry ends, which
// is long before the document expires. The runner tests that same time on its own
// clock, so an honest report never carries a later start.
func TestScriptWorkRefusesAStartAfterItsEntryEnded(t *testing.T) {
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	asked, retried := f.script(t, scriptSeed{unassigned: true}), f.script(t, scriptSeed{retries: 1})
	request, retry := f.runNow(t, asked, f.mac.id), uuid.NewString()
	f.exec(t, `INSERT INTO managed_script_run_requests(id,script_id,script_revision,device_id,origin,requested_at,expires_at) VALUES($1,$2,1,$3,'retry',now(),now()+interval '1 hour')`, retry, retried, f.mac.id)
	payload, _ := f.work(t, f.mac)

	// Two hours pass: both entries ended an hour ago and the document lives on.
	const age = uint64(2 * time.Hour / time.Millisecond)
	f.exec(t, `UPDATE script_work_documents SET issued_at=issued_at-interval '2 hours',expires_at=expires_at-interval '2 hours'`)
	f.exec(t, `UPDATE script_work_entries SET not_after=not_after-interval '2 hours'`)
	f.exec(t, `UPDATE managed_script_run_requests SET requested_at=requested_at-interval '2 hours',expires_at=expires_at-interval '2 hours'`)
	payload.IssuedAt, payload.ExpiresAt = payload.IssuedAt-age, payload.ExpiresAt-age
	started := func(id string, after uint64) protocol.ScriptWorkRunV1 {
		run := runOf(payload, workEntry(t, payload, id), 0)
		at := workEntry(t, payload, id).NotAfter - age + after
		run.StartedAt, run.FinishedAt = &at, &at
		return run
	}
	for _, id := range []string{request, retry} {
		f.report(t, f.mac, started(id, 1), http.StatusUnprocessableEntity)
	}
	if stored := f.count(t, `SELECT count(*) FROM script_work_runs`); stored != 0 {
		t.Fatalf("%d refused runs were stored", stored)
	}
	if settled := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE completed_at IS NOT NULL`); settled != 0 {
		t.Fatalf("a refused run settled %d requests", settled)
	}
	// The requests have lapsed, so they do not come back.
	f.nextMinute(t)
	if next, _ := f.work(t, f.mac); slices.Contains(workIDs(next), request) || slices.Contains(workIDs(next), retry) {
		t.Fatalf("a lapsed request is signed again: %v", workIDs(next))
	}

	// A start at the last moment is good, however late the report comes. The
	// runner reports a request that it never started, and the history shows that.
	f.report(t, f.mac, started(request, 0), http.StatusOK)
	unstarted := runOf(payload, workEntry(t, payload, retry), 0)
	unstarted.Outcome, unstarted.ExitCode, unstarted.StartedAt, unstarted.FinishedAt, unstarted.Stdout = "not-started", nil, nil, nil, ""
	f.report(t, f.mac, unstarted, http.StatusOK)
	runs, err := managedscript.NewService(f.h.ApplicationPool()).Runs(t.Context(), f.owner, managedscript.RunFilter{ScriptID: retried})
	if err != nil || len(runs) != 1 || runs[0].Outcome != "not-started" {
		t.Fatalf("history of a request that lapsed = %+v, %v", runs, err)
	}
	if open := f.count(t, `SELECT count(*) FROM managed_script_run_requests WHERE completed_at IS NULL`); open != 0 {
		t.Fatalf("%d answered requests are still open", open)
	}
}

func TestScriptWorkAttributeRuns(t *testing.T) {
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	attributes := customattribute.NewService(f.h.ApplicationPool())
	definition := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Cycle count", ValueType: "integer", Script: &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo 17", IntervalSeconds: 3600}}
	if _, err := attributes.Create(t.Context(), f.owner, 0, []customattribute.Definition{definition}); err != nil {
		t.Fatal(err)
	}
	// Exactly the output that runOf reports.
	f.exec(t, `UPDATE custom_attribute_scripts SET output_bytes_per_stream=$1`, len("masked output"))
	payload, _ := f.work(t, f.mac)
	value, valueType := json.RawMessage("17"), "integer"
	run := runOf(payload, payload.Entries[0], 0)
	run.Attribute = &protocol.ScriptWorkRunAttributeV1{DefinitionID: uuid.NewString(), ValueType: &valueType, Value: &value}
	f.report(t, f.mac, run, http.StatusUnprocessableEntity)
	run.Attribute.DefinitionID = definition.DefinitionID
	over := run
	over.Stdout += "s"
	f.report(t, f.mac, over, http.StatusUnprocessableEntity)
	f.report(t, f.mac, run, http.StatusOK)
	read := func(stale bool, failure string) {
		t.Helper()
		_, values, err := attributes.List(t.Context(), f.owner)
		if err != nil || len(values) != 1 || values[0].Value != float64(17) || values[0].Stale != stale || values[0].LastError != failure {
			t.Fatalf("attribute = %+v, %v", values, err)
		}
	}
	read(false, "")
	time.Sleep(5 * time.Millisecond) // The next start must be later, and not in the future.
	failed := runOf(payload, payload.Entries[0], 0)
	at := payload.IssuedAt + 1
	failed.StartedAt, failed.FinishedAt, failed.Outcome, failed.ExitCode, failed.Stdout = &at, &at, "interpreter-unavailable", nil, ""
	f.report(t, f.mac, failed, http.StatusOK)
	read(true, "refused-interpreter-unavailable")

	// The Mac masks what looks like a secret. A masked text is not what the script
	// printed, so it is never the value.
	masked := customattribute.Definition{DefinitionID: uuid.NewString(), Name: "Sign-in rule", ValueType: "string", Script: &customattribute.Script{RunAs: "root", Interpreter: "zsh", Body: "echo rule", IntervalSeconds: 3600}}
	if _, err := attributes.Create(t.Context(), f.owner, 1, []customattribute.Definition{definition, masked}); err != nil {
		t.Fatal(err)
	}
	f.nextMinute(t)
	payload, _ = f.work(t, f.mac)
	index := slices.IndexFunc(payload.Entries, func(entry protocol.ScriptWorkEntryV1) bool {
		return entry.Attribute != nil && entry.Attribute.DefinitionID == masked.DefinitionID
	})
	if index < 0 {
		t.Fatal("the string attribute's script is not in the document")
	}
	time.Sleep(5 * time.Millisecond) // The second start must not be in the future.
	for i, step := range []struct {
		text, failure string
		stale         bool
	}{{"Password: not set", "", false}, {"Password: [REDACTED]", "output-unavailable", true}} {
		encoded, err := json.Marshal(step.text)
		if err != nil {
			t.Fatal(err)
		}
		text, kind, at := json.RawMessage(encoded), "string", payload.IssuedAt+uint64(i) // #nosec G115 -- a small index.
		run := runOf(payload, payload.Entries[index], 0)
		run.StartedAt, run.FinishedAt = &at, &at
		run.Attribute = &protocol.ScriptWorkRunAttributeV1{DefinitionID: masked.DefinitionID, ValueType: &kind, Value: &text}
		f.report(t, f.mac, run, http.StatusOK)
		_, values, err := attributes.List(t.Context(), f.owner)
		if err != nil {
			t.Fatal(err)
		}
		found := slices.IndexFunc(values, func(value customattribute.Value) bool { return value.DefinitionID == masked.DefinitionID })
		if found < 0 || values[found].Value != "Password: not set" || values[found].Stale != step.stale || values[found].LastError != step.failure {
			t.Fatalf("after %q the attribute = %+v", step.text, values)
		}
	}
}

func TestScriptWorkErasureAndMissingKey(t *testing.T) {
	f := newScriptWorkFixture(t)
	// Only a standing assignment is checked here; the fixture must see it.
	f.pollContext = auth.NewDeliveryFixture(t)
	f.reportRunner(t, f.mac)
	f.script(t, scriptSeed{})
	payload, _ := f.work(t, f.mac)
	f.report(t, f.mac, runOf(payload, payload.Entries[0], 0), http.StatusOK)
	const rows = `SELECT (SELECT count(*) FROM script_work_documents WHERE device_id=$1)+(SELECT count(*) FROM script_work_entries)
		+(SELECT count(*) FROM script_work_runs WHERE device_id=$1)+(SELECT count(*) FROM script_work_devices WHERE device_id=$1)`
	if stored := f.count(t, rows, f.mac.id); stored != 4 {
		t.Fatalf("the Mac has %d script work rows, want one in each table", stored)
	}
	f.exec(t, `UPDATE managed_endpoints SET status='revoked',revoked_at=now() WHERE id=$1`, f.mac.id)
	f.send(t, http.MethodGet, agentScriptWorkPath, f.mac.token, nil, http.StatusUnauthorized)
	if _, err := f.h.ApplicationPool().Exec(t.Context(), `SELECT erase_revoked_device($1)`, f.mac.id); err != nil {
		t.Fatal(err)
	}
	if left := f.count(t, rows, f.mac.id); left != 0 {
		t.Fatalf("erasure left %d script work rows", left)
	}

	bare := newVersionLockReaderHTTPFixture(t)
	material := sha256.Sum256([]byte("no key yet"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	unkeyed := &scriptWorkFixture{versionLockReaderHTTPFixture: bare}
	unkeyed.mount(t, policy.NewService(bare.h.ApplicationPool(), keys, audit.NewPostgresAppender()))
	unkeyed.send(t, http.MethodGet, agentPolicyRootPath, "", nil, http.StatusServiceUnavailable)
}
