package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// scriptKeyFixture adds an Owner's console to the device routes. old is the
// server's first policy key and current its second. old still signs for the
// Macs that hold it.
type scriptKeyFixture struct {
	*scriptWorkFixture
	console      *readScopeFixture
	old, current protocol.PolicyRootV1
}

func newScriptKeyFixture(t *testing.T) *scriptKeyFixture {
	t.Helper()
	work := newScriptWorkFixture(t)
	app := work.h.ApplicationPool()
	owner, creds := seedReadScopeSession(t.Context(), t, work.h, authz.Owner)
	tokens, err := apitoken.NewService(app)
	if err != nil {
		t.Fatal(err)
	}
	work.mountKeys(t, work.signer)
	router, reads := newReadScopeRouter(t, work.h, tokens, 50)
	f := &scriptKeyFixture{scriptWorkFixture: work, old: work.root,
		console: &readScopeFixture{t: t, ctx: t.Context(), h: work.h, owner: owner, creds: creds, tokens: tokens, router: router, reads: reads}}
	// The first Mac enrolled with the old key.
	f.exec(t, `INSERT INTO policy_bootstrap_entitlements(device_id,key_id,enrollment_session_id,key_fingerprint,device_authority_version,expected_policy_key_epoch,canonical_origin,created_at)
		SELECT device_id,key_id,id,sha256(uuid_send(key_id)),1,1,'https://control.example.test',now() FROM device_sessions WHERE device_id=$1 ORDER BY created_at DESC,id LIMIT 1`, f.mac.id)
	f.keys(t, http.MethodPost, "/change", `{"epoch":1}`, http.StatusOK)
	// The public route names the active key and nothing else.
	response := f.send(t, http.MethodGet, agentPolicyRootPath, "", nil, http.StatusOK)
	if f.current, err = protocol.DecodePolicyRootV1(response.Body.Bytes()); err != nil || f.old.SigningKeyEpoch != 1 || f.current.SigningKeyEpoch != 2 || f.current.PublicKey == f.old.PublicKey {
		t.Fatalf("policy root after the change = %+v, before it %+v: %v", f.current, f.old, err)
	}
	return f
}

func (f *scriptWorkFixture) mountKeys(t *testing.T, service *policy.Service) {
	t.Helper()
	if err := MountPolicySigningKeyRoutes(f.router, PolicySigningKeyRoutesConfig{
		Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, Profile: &policySigningKeyFake{}, ExpectedOrigin: readScopeOrigin,
	}); err != nil {
		t.Fatal(err)
	}
}

// serve answers with another policy service, as after a restart with another
// wrapping key.
func (f *scriptKeyFixture) serve(t *testing.T, service *policy.Service) {
	t.Helper()
	f.router = chi.NewRouter()
	f.mount(t, service)
	f.mountKeys(t, service)
}

// loseKeys restarts the server with a wrapping key that opens neither policy key.
func (f *scriptKeyFixture) loseKeys(t *testing.T) {
	t.Helper()
	wrapping, err := policy.NewStaticWrappingKeyProvider(1, bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.serve(t, policy.NewService(f.h.ApplicationPool(), wrapping, audit.NewPostgresAppender()))
}

// replaceLostKeys makes the third key, which no old key could sign for.
func (f *scriptKeyFixture) replaceLostKeys(t *testing.T) protocol.PolicyRootV1 {
	t.Helper()
	left := f.macsOn(t, 1) + f.macsOn(t, 2)
	f.keys(t, http.MethodPost, "/change", fmt.Sprintf(`{"epoch":2,"macsLeftBehind":%d}`, left), http.StatusOK)
	next, err := protocol.DecodePolicyRootV1(f.send(t, http.MethodGet, agentPolicyRootPath, "", nil, http.StatusOK).Body.Bytes())
	if err != nil || next.SigningKeyEpoch != 3 {
		t.Fatalf("policy root after the replacement = %+v: %v", next, err)
	}
	return next
}

// keys calls the Owner's signing key routes.
func (f *scriptKeyFixture) keys(t *testing.T, method, path, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	if body != "" {
		raw = []byte(body)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, f.console.browserRequest(method, policySigningKeyPath+path, raw))
	if response.Code != want {
		t.Fatalf("%s %s %s = %d %s, want %d", method, path, body, response.Code, response.Body, want)
	}
	return response
}

// macsOn is how many Macs the console says hold the key.
func (f *scriptKeyFixture) macsOn(t *testing.T, epoch int64) int64 {
	t.Helper()
	var status policySigningKeyStatus
	if err := json.Unmarshal(f.keys(t, http.MethodGet, "", "", http.StatusOK).Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(status.Keys, func(key policySigningKeyView) bool { return key.Epoch == epoch })
	if index < 0 {
		t.Fatalf("no key %d in %+v", epoch, status.Keys)
	}
	return status.Keys[index].Macs
}

func keyFingerprint(t *testing.T, root protocol.PolicyRootV1) string {
	t.Helper()
	fingerprint, err := protocol.ComputePolicyKeyFingerprintV2(root.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

// hold is why the device page says the server signs no scripts for the Mac.
func (f *scriptKeyFixture) hold(t *testing.T, mac workMac) string {
	t.Helper()
	response := f.console.serve(f.console.browserRequest(http.MethodGet, "/api/v1/devices/"+mac.id, nil))
	var detail struct {
		ScriptReadiness struct {
			SigningHold *string `json:"signingHold"`
		} `json:"scriptReadiness"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &detail); response.Code != http.StatusOK || err != nil {
		t.Fatalf("device detail = %d %s: %v", response.Code, response.Body, err)
	}
	if detail.ScriptReadiness.SigningHold == nil {
		return ""
	}
	return *detail.ScriptReadiness.SigningHold
}

func (f *scriptKeyFixture) noWork(t *testing.T, mac workMac) {
	t.Helper()
	f.send(t, http.MethodGet, agentScriptWorkPath, mac.token, nil, http.StatusNoContent)
}

func (f *scriptKeyFixture) documents(t *testing.T) int {
	t.Helper()
	return f.count(t, `SELECT count(*) FROM script_work_documents`)
}

// workAfter checks each document with f.root, so a document signed with any
// other key fails the test.
func TestScriptWorkIsSignedWithTheKeyEachMacHolds(t *testing.T) {
	f := newScriptKeyFixture(t)
	withdrawn := f.script(t, scriptSeed{interval: 3600})
	f.runNow(t, f.script(t, scriptSeed{unassigned: true}), f.other.id)

	// No key is reported yet, so each Mac gets the key it enrolled with. The
	// other Mac has no record of one and takes the active key.
	f.reportNoKey(t, f.mac)
	f.reportNoKey(t, f.other)
	f.root = f.current
	f.work(t, f.other)
	f.root = f.old
	first, _ := f.work(t, f.mac)

	// The runner names the same key: nothing is signed again.
	f.reportKey(t, f.mac, 1, keyFingerprint(t, f.old))
	if same, _ := f.work(t, f.mac); same.IssuedAt != first.IssuedAt {
		t.Fatal("a report of the same key signed a new document")
	}
	// A withdrawal reaches a Mac that is still on the retiring key, at once.
	f.exec(t, `UPDATE managed_script_assignments SET removed_at=now() WHERE script_id=$1`, withdrawn)
	empty, _ := f.work(t, f.mac)
	if len(empty.Entries) != 0 || empty.IssuedAt <= first.IssuedAt {
		t.Fatalf("after the withdrawal the Mac on the old key has %v", workIDs(empty))
	}

	// The runner moves to the new key. What it may run is the same, and only the
	// key differs. The document for the old key is never served to it.
	f.reportKey(t, f.mac, 2, keyFingerprint(t, f.current))
	f.noWork(t, f.mac)
	f.nextMinute(t)
	f.root = f.current
	moved, _ := f.work(t, f.mac)
	if len(moved.Entries) != 0 || moved.IssuedAt <= empty.IssuedAt || moved.SigningKeyEpoch != 2 {
		t.Fatalf("after the move the Mac has %+v", moved)
	}
	if hold := f.hold(t, f.mac); hold != "" {
		t.Fatalf("a Mac on a valid key is held: %s", hold)
	}
}

// The Mac's service account can forge the report, so epoch and fingerprint must
// both name one key of this server. Another key is never used in its place.
func TestScriptWorkIsNotSignedForAnUnknownKey(t *testing.T) {
	f := newScriptKeyFixture(t)
	f.script(t, scriptSeed{})
	elsewhere := strings.Repeat("A", 43)
	before := f.macsOn(t, 1)
	for name, report := range map[string]struct {
		epoch       uint64
		fingerprint string
	}{
		"the old epoch with the new key":   {1, keyFingerprint(t, f.current)},
		"the new epoch with the old key":   {2, keyFingerprint(t, f.old)},
		"an epoch the server never had":    {3, keyFingerprint(t, f.current)},
		"a key the server never had":       {2, elsewhere},
		"epoch zero":                       {0, elsewhere},
		"the largest epoch the wire holds": {protocol.ScriptWorkV1MaximumInteger, elsewhere},
	} {
		f.reportKey(t, f.mac, report.epoch, report.fingerprint)
		f.noWork(t, f.mac)
		if hold, signed := f.hold(t, f.mac), f.documents(t); hold != "key-unknown" || signed != 0 {
			t.Errorf("%s: %d documents signed and the console says %q", name, signed, hold)
		}
	}
	// A forged report cannot add a Mac to a key it does not hold.
	f.reportKey(t, f.other, 1, keyFingerprint(t, f.current))
	if after := f.macsOn(t, 1); after != before {
		t.Errorf("%d Macs hold the old key, want %d", after, before)
	}
	f.reportKey(t, f.mac, 1, keyFingerprint(t, f.old))
	f.root = f.old
	f.work(t, f.mac)
}

// A key stays while an enrolled Mac's agent or its script runner holds it.
func TestRetiringAKeyWaitsForEveryScriptRunner(t *testing.T) {
	f := newScriptKeyFixture(t)
	f.runNow(t, f.script(t, scriptSeed{unassigned: true}), f.other.id)
	if enrolled := f.macsOn(t, 1); enrolled != 1 {
		t.Fatalf("%d Macs hold the old key, want the one that enrolled with it", enrolled)
	}
	revoke := func(mac workMac) {
		t.Helper()
		f.exec(t, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, mac.id)
	}
	refused := func(want int64) {
		t.Helper()
		if macs := f.macsOn(t, 1); macs != want {
			t.Fatalf("%d Macs hold the old key, want %d", macs, want)
		}
		if answer := f.keys(t, http.MethodPost, "/1/retire", `{}`, http.StatusConflict).Body.String(); !strings.Contains(answer, `"error":"signing-key-in-use"`) {
			t.Fatalf("the refusal is %s", answer)
		}
	}
	// The agents of these two Macs have the new key. Only their runners have the
	// old one.
	lost := f.enrol(t)
	f.reportKey(t, f.other, 1, keyFingerprint(t, f.old))
	f.reportKey(t, lost, 1, keyFingerprint(t, f.old))
	// A Mac that holds the key in both places counts once.
	f.reportKey(t, f.mac, 1, keyFingerprint(t, f.old))
	refused(3)

	// Revoking a Mac ends the claim of its agent and of its runner.
	revoke(f.mac)
	refused(2)
	revoke(lost)
	refused(1)
	// A runner's last report counts however old it is, and the key still signs.
	f.exec(t, `UPDATE script_work_devices SET last_requested_at=now()-interval '1 year',status_at=now()-interval '1 year' WHERE device_id=$1`, f.other.id)
	refused(1)
	f.root = f.old
	f.work(t, f.other)

	// The last runner moves to the new key, and nothing holds the old one.
	f.reportKey(t, f.other, 2, keyFingerprint(t, f.current))
	if macs := f.macsOn(t, 1); macs != 0 {
		t.Fatalf("%d Macs hold the old key after the move", macs)
	}
	f.keys(t, http.MethodPost, "/1/retire", `{}`, http.StatusOK)
	f.nextMinute(t)
	f.root = f.current
	f.work(t, f.other)
	// An old pin file cannot bring the key back.
	f.reportKey(t, f.other, 1, keyFingerprint(t, f.old))
	f.noWork(t, f.other)
}

// A runner may still name a key after it retired, for example from an old pin.
func TestScriptWorkIsNotSignedForARetiredKey(t *testing.T) {
	f := newScriptKeyFixture(t)
	withdrawn := f.script(t, scriptSeed{})
	f.reportKey(t, f.mac, 1, keyFingerprint(t, f.old))
	f.root = f.old
	f.work(t, f.mac)
	f.exec(t, `UPDATE policy_signing_roots SET state='retired',retired_at=now(),nonce=NULL,ciphertext=NULL,tag=NULL WHERE epoch=1`)

	// Neither the held document nor a new one is served, even for a withdrawal,
	// and no other key steps in.
	f.noWork(t, f.mac)
	f.exec(t, `UPDATE managed_script_assignments SET removed_at=now() WHERE script_id=$1`, withdrawn)
	f.nextMinute(t)
	f.noWork(t, f.mac)
	if signed := f.documents(t); signed != 1 {
		t.Fatalf("%d documents, want only the one signed before the key retired", signed)
	}
	if hold := f.hold(t, f.mac); hold != "key-retired" {
		t.Fatalf("the console says %q", hold)
	}
	// A runner that has not reported a key falls back to the enrolment key only,
	// and that has retired as well.
	f.reportNoKey(t, f.mac)
	f.noWork(t, f.mac)
	// Given the active key, the Mac gets work again.
	f.reportKey(t, f.mac, 2, keyFingerprint(t, f.current))
	f.root = f.current
	f.work(t, f.mac)
}

// After a lost key is replaced, the Macs whose runners hold it get no work and
// their device pages say why. No other key steps in.
func TestScriptWorkIsHeldForALostKey(t *testing.T) {
	f := newScriptKeyFixture(t)
	f.script(t, scriptSeed{})
	f.runNow(t, f.script(t, scriptSeed{unassigned: true}), f.other.id)
	f.reportKey(t, f.mac, 1, keyFingerprint(t, f.old))
	f.reportKey(t, f.other, 2, keyFingerprint(t, f.current))
	f.loseKeys(t)
	// Until the Owner replaces it, the key may only need the right wrapping key.
	f.send(t, http.MethodGet, agentScriptWorkPath, f.mac.token, nil, http.StatusServiceUnavailable)

	next := f.replaceLostKeys(t)
	for name, mac := range map[string]workMac{"the first key": f.mac, "the second key": f.other} {
		f.noWork(t, mac)
		if hold, signed := f.hold(t, mac), f.documents(t); hold != "key-lost" || signed != 0 {
			t.Errorf("%s: %d documents signed and the console says %q", name, signed, hold)
		}
	}
	// A runner with no report falls back to the enrolment key, which is lost too.
	f.reportNoKey(t, f.mac)
	f.noWork(t, f.mac)
	if hold := f.hold(t, f.mac); hold != "key-lost" {
		t.Errorf("without a report the console says %q", hold)
	}
	// Given the new key, a Mac gets work again.
	f.reportKey(t, f.other, 3, keyFingerprint(t, next))
	f.root = next
	f.work(t, f.other)
	if hold := f.hold(t, f.other); hold != "" {
		t.Errorf("a Mac on the new key is held: %s", hold)
	}
}

// The hold ends by itself when the right wrapping key opens the lost key again.
func TestARestoredWrappingKeyEndsTheHoldOnALostKey(t *testing.T) {
	f := newScriptKeyFixture(t)
	f.script(t, scriptSeed{})
	f.reportKey(t, f.mac, 1, keyFingerprint(t, f.old))
	f.loseKeys(t)
	f.replaceLostKeys(t)
	material := sha256.Sum256([]byte("ordinary delivery fixture"))
	right, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		keys policy.WrappingKeyProvider
		lost bool
	}{{"no wrapping key to try", nil, true}, {"the right wrapping key", right, false}} {
		device, err := ownerread.NewService(f.h.ApplicationPool(), 50, 1<<20).WithPolicyKeys(test.keys).Device(t.Context(), f.console.owner, f.mac.id)
		if err != nil || device.ScriptReadiness == nil || *device.ScriptReadiness == nil {
			t.Fatalf("%s: device = %+v: %v", test.name, device, err)
		}
		if hold := (*device.ScriptReadiness).SigningHold; (hold != nil) != test.lost || (hold != nil && *hold != policy.ScriptKeyLost) {
			t.Errorf("%s: hold = %v, want lost %t", test.name, hold, test.lost)
		}
	}
	f.serve(t, f.signer)
	f.root = f.old
	f.work(t, f.mac)
}

// Signing waits for a retirement that is under way, and then sees it.
func TestScriptWorkWaitsForAKeyRetirement(t *testing.T) {
	f := newScriptKeyFixture(t)
	f.script(t, scriptSeed{})
	f.reportKey(t, f.mac, 1, keyFingerprint(t, f.old))
	tx, err := f.h.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err := policy.LockStateForUpdate(t.Context(), tx); err != nil {
		t.Fatal(err)
	}
	var blocker int32
	if err := tx.QueryRow(t.Context(), `SELECT pg_backend_pid()`).Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `UPDATE policy_signing_roots SET state='retired',retired_at=now(),nonce=NULL,ciphertext=NULL,tag=NULL WHERE epoch=1`); err != nil {
		t.Fatal(err)
	}
	answered := make(chan int, 1)
	go func() {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, agentScriptWorkPath, http.NoBody)
		request.Header.Set("Authorization", "Bearer "+f.mac.token)
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		answered <- response.Code
	}()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var waiting bool
		if err := f.h.AdminPool().QueryRow(t.Context(), `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, blocker).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case code := <-answered:
			t.Fatalf("work answered %d while the key was retiring", code)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("work never waited for the retirement")
		}
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code := <-answered; code != http.StatusNoContent {
		t.Fatalf("work = %d after the key retired, want 204", code)
	}
	if signed := f.documents(t); signed != 0 {
		t.Fatalf("%d documents were signed with a key that had retired", signed)
	}
}
