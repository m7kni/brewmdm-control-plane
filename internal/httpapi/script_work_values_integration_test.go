package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	nameParameter   = `[{"name":"PARAM_NAME","value":"","source":"device_name"}]`
	serialParameter = `[{"name":"PARAM_SERIAL","value":"","source":"serial_number"}]`
	emailParameter  = `[{"name":"PARAM_EMAIL","value":"","source":"user_email"}]`
)

// onlyValue is the one parameter that an entry carries.
func onlyValue(t *testing.T, payload protocol.ScriptWorkPayloadV1, entry string) string {
	t.Helper()
	parameters := workEntry(t, payload, entry).Parameters
	if len(parameters) != 1 {
		t.Fatalf("entry has %d parameters, want 1", len(parameters))
	}
	return parameters[0].Value
}

func (f *scriptWorkFixture) nextWork(t *testing.T, mac workMac) protocol.ScriptWorkPayloadV1 {
	t.Helper()
	f.nextMinute(t)
	payload, _ := f.work(t, mac)
	return payload
}

func (f *scriptWorkFixture) rename(t *testing.T, mac workMac, name string) {
	t.Helper()
	f.exec(t, `UPDATE managed_endpoints SET name=$2 WHERE id=$1`, mac.id, name)
}

// person adds a directory user who has signed in, and returns the user's subject
// and the ID of the verified contact.
func (f *scriptWorkFixture) person(t *testing.T, email string) (string, string) {
	t.Helper()
	user, identity, contact := uuid.New(), uuid.New(), uuid.New()
	subject := "subject-" + user.String()
	index := sha256.Sum256([]byte(subject))
	f.exec(t, `INSERT INTO users(id,state) VALUES($1,'active')`, user)
	f.exec(t, `INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) SELECT $1::uuid,id,issuer,$2::text,$3::uuid FROM oidc_connections`, identity, subject, user)
	f.exec(t, `INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
		SELECT gen_random_uuid(),$1::text,$1::text,$2::uuid,$3::uuid,issuer,$1::text,true,now(),now() FROM oidc_connections`, subject, user, identity)
	f.exec(t, `INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id) VALUES($1,$2,1,$3,$4,$5,$6,'verified','oidc',$7)`,
		contact, user, index[:], bytes.Repeat([]byte{1}, 12), []byte("sealed"), bytes.Repeat([]byte{2}, 16), identity)
	f.emails[contact.String()] = email
	return subject, contact.String()
}

func (f *scriptWorkFixture) assignPerson(t *testing.T, mac workMac, subject string) {
	t.Helper()
	f.exec(t, `UPDATE device_directory_assignments SET ended_at=clock_timestamp(),end_reason='reassigned' WHERE device_id=$1 AND ended_at IS NULL`, mac.id)
	f.exec(t, `INSERT INTO device_directory_assignments(id,device_id,kind,provider,subject_id,source,verified,assigned_by_user_id,started_at)
		SELECT gen_random_uuid(),$1::uuid,'user',issuer,$2::text,'manual',true,$3::uuid,clock_timestamp() FROM oidc_connections`, mac.id, subject, f.owner.UserID)
}

// The name is data all the way: signed as it is, and only text to the shell.
func TestScriptWorkSendsADeviceNameAsData(t *testing.T) {
	t.Parallel()
	f := newScriptWorkFixture(t)
	marker := filepath.Join(t.TempDir(), "ran")
	name := "Reception \"; touch '" + marker + "'; $(touch '" + marker + "') `touch '" + marker + "'` $HOME é"
	f.rename(t, f.mac, name)
	script := f.script(t, scriptSeed{interval: 3600, parameters: nameParameter, body: `printf %s "$PARAM_NAME"`})
	f.reportRunner(t, f.mac)
	payload, _ := f.work(t, f.mac)
	entry := workEntry(t, payload, script)
	if got := onlyValue(t, payload, script); got != name || entry.Body != `printf %s "$PARAM_NAME"` {
		t.Fatalf("signed %q with body %q, want the name unchanged and the body untouched", got, entry.Body)
	}
	run := exec.CommandContext(t.Context(), "bash", "-s")
	run.Stdin = strings.NewReader(entry.Body)
	run.Env = append(os.Environ(), entry.Parameters[0].Name+"="+entry.Parameters[0].Value)
	output, err := run.Output()
	if err != nil || string(output) != name {
		t.Fatalf("the script read %q: %v", output, err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("the name ran a command: %v", err)
	}
}

// A script gets the exact value or an empty one, and a new value reaches it in the
// next document.
func TestScriptWorkFollowsAMacsValues(t *testing.T) {
	t.Parallel()
	f := newScriptWorkFixture(t)
	f.rename(t, f.mac, "First name")
	named := f.script(t, scriptSeed{interval: 3600, parameters: nameParameter})
	serial := f.script(t, scriptSeed{interval: 3600, parameters: serialParameter})
	f.reportRunner(t, f.mac)
	first, _ := f.work(t, f.mac)
	if got := onlyValue(t, first, named); got != "First name" {
		t.Fatalf("name = %q", got)
	}
	if got := onlyValue(t, first, serial); got != "" {
		t.Fatalf("a Mac that reported no serial number has %q", got)
	}
	if again := f.nextWork(t, f.mac); again.IssuedAt != first.IssuedAt {
		t.Fatal("the same values signed a new document")
	}

	longest := strings.Repeat("n", int(protocol.ScriptWorkV1ParameterValueBytes))
	for name, want := range map[string]string{"Second name": "Second name", longest: longest, longest + "n": "", "two\nlines": ""} {
		f.rename(t, f.mac, name)
		if got := onlyValue(t, f.nextWork(t, f.mac), named); got != want {
			t.Errorf("a name of %d bytes gives %q, want %q", len(name), got, want)
		}
	}

	observation, channel := uuid.New(), "script-values-mac"
	f.exec(t, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,now(),now(),$3,'{"hardware":{"serialNumber":"FIXTURE1"}}')`, observation, f.mac.id, bytes.Repeat([]byte{7}, 32))
	f.exec(t, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,now(),now())`, f.mac.id, observation)
	if got := onlyValue(t, f.nextWork(t, f.mac), serial); got != "FIXTURE1" {
		t.Fatalf("serial number = %q", got)
	}
	// A linked MDM device with another serial number makes both doubtful.
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,serial_number) VALUES($1,'FIXTURE2')`, channel)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES(gen_random_uuid(),$1,$1,'device','topic','magic','aa',true,1)`, channel)
	f.exec(t, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES(gen_random_uuid(),$1,$2,'verified','verified','{}',$3,now())`, channel, f.mac.id, make([]byte, 32))
	if got := onlyValue(t, f.nextWork(t, f.mac), serial); got != "" {
		t.Fatalf("two serial numbers gave %q", got)
	}
}

func TestScriptWorkAuditsOnlySelectedRequests(t *testing.T) {
	t.Parallel()
	f := newScriptWorkFixture(t)
	f.reportRunner(t, f.mac)
	plain := f.script(t, scriptSeed{interval: 3600})
	first, _ := f.work(t, f.mac)
	const email = "handoff@example.test"
	subject, contact := f.person(t, email)
	f.assignPerson(t, f.mac, subject)
	delete(f.emails, contact)
	request := f.runNow(t, f.script(t, scriptSeed{unassigned: true, parameters: emailParameter}), f.mac.id)
	check := func(stage string, want int) {
		t.Helper()
		const allowed = ` FROM audit_events a WHERE a.event_type='access.delivery.decision' AND a.subject_id=$1 AND a.data->>'target'=$2 AND a.data->>'reason'='allowed'`
		events := f.count(t, `SELECT count(*)`+allowed, request, f.mac.id)
		linked := f.count(t, `SELECT count(*) FROM outbox_events o WHERE EXISTS (SELECT 1`+allowed+` AND a.id=(o.payload->>'auditEventId')::uuid)`, request, f.mac.id)
		if events != want || linked != want {
			t.Errorf("%s: allowed decisions/outbox = %d/%d, want %d each", stage, events, linked, want)
		}
	}
	for range 2 {
		cached, _ := f.work(t, f.mac)
		if cached.IssuedAt != first.IssuedAt || !slices.Equal(workIDs(cached), []string{plain}) {
			t.Fatalf("expected the earlier document, got %v", workIDs(cached))
		}
		check("cached before request", 0)
	}
	for range 2 {
		if ids := workIDs(f.nextWork(t, f.mac)); !slices.Equal(ids, []string{plain}) {
			t.Fatalf("work while the parameter is unreadable = %v", ids)
		}
		check("omitted", 0)
	}
	f.emails[contact] = email
	f.nextMinute(t)
	func() {
		f.exec(t, `REVOKE INSERT ON outbox_events FROM brewmdm_app`)
		defer f.exec(t, `GRANT INSERT ON outbox_events TO brewmdm_app`)
		f.send(t, http.MethodGet, agentScriptWorkPath, f.mac.token, nil, http.StatusServiceUnavailable)
	}()
	if f.count(t, `SELECT count(*) FROM script_work_entries WHERE entry_id=$1`, request) != 0 {
		t.Fatal("the request was persisted without its delivery evidence")
	}
	check("failed outbox write", 0)
	selected, _ := f.work(t, f.mac)
	if onlyValue(t, selected, request) != email {
		t.Fatal("the selected request did not receive its parameter")
	}
	check("selected", 1)
	if cached, _ := f.work(t, f.mac); cached.IssuedAt != selected.IssuedAt {
		t.Fatal("expected cached redelivery")
	}
	check("cached after selection", 1)
}

// An address goes to its own Mac, in the current document, and nowhere else.
func TestScriptWorkKeepsAnAddressToItsMac(t *testing.T) {
	t.Parallel()
	const first, second = "first-canary@example.test", "second-canary@example.test"
	f := newScriptWorkFixture(t)
	script := f.script(t, scriptSeed{interval: 3600, parameters: emailParameter})
	plain := f.script(t, scriptSeed{interval: 3600})
	request := f.runNow(t, script, f.other.id)
	f.reportRunner(t, f.mac)
	f.reportRunner(t, f.other)
	if payload, _ := f.work(t, f.mac); onlyValue(t, payload, script) != "" {
		t.Fatal("a Mac with no assigned user has an address")
	}

	subject, contact := f.person(t, first)
	f.assignPerson(t, f.mac, subject)
	if got := onlyValue(t, f.nextWork(t, f.mac), script); got != first {
		t.Fatalf("address = %q", got)
	}
	if others, _ := f.work(t, f.other); onlyValue(t, others, request) != "" {
		t.Fatal("another Mac has an address")
	}

	// Custody that cannot open the address holds back this script alone, and the
	// address is not signed as if the Mac had none.
	delete(f.emails, contact)
	if ids := workIDs(f.nextWork(t, f.mac)); !slices.Equal(ids, []string{plain}) {
		t.Fatalf("entries with an unreadable address = %v, want the other script only", ids)
	}
	if held := f.count(t, `SELECT count(*) FROM script_work_documents WHERE device_id=$1 AND superseded_at IS NULL AND left_out=ARRAY[$2::uuid]`, f.mac.id, script); held != 1 {
		t.Fatal("the document does not record the script that it left out")
	}
	if !strings.Contains(f.logs.String(), script) {
		t.Fatal("no log line names the script that was left out")
	}

	next, _ := f.person(t, second)
	f.assignPerson(t, f.mac, next)
	if got := onlyValue(t, f.nextWork(t, f.mac), script); got != second {
		t.Fatalf("address after a new assignment = %q", got)
	}
	const holding = `SELECT count(*) FROM script_work_documents WHERE position(convert_to($1,'UTF8') IN payload)>0`
	if old, current := f.count(t, holding, first), f.count(t, holding, second); old != 0 || current != 1 {
		t.Fatalf("documents with the old address %d, with the new one %d, want 0 and 1", old, current)
	}
	if logs := f.logs.String(); strings.Contains(logs, first) || strings.Contains(logs, second) {
		t.Fatal("an address reached the log")
	}
}

func TestScriptSourcesAreSavedWithTheRevision(t *testing.T) {
	t.Parallel()
	f := newRootScriptFixture(t)
	save := func(parameters string, want int, out any) {
		t.Helper()
		f.ask(t, http.MethodPost, f.path("/revisions"), map[string]any{
			"interpreter": "zsh", "executionContext": "root", "body": "true", "timeoutMilliseconds": 1000, "outputBytesPerStream": 1024, "parameters": json.RawMessage(parameters),
		}, want, out)
	}
	save(`[{"name":"PARAM_MAC","source":"hostname"}]`, http.StatusBadRequest, nil)
	save(`[{"name":"PARAM_MAC","value":"typed","source":"device_name"}]`, http.StatusBadRequest, nil)
	save(`[{"name":"PARAM_MAC","source":"device_name"}]`, http.StatusCreated, nil)
	var saved struct {
		Revisions []struct{ Parameters []map[string]string }
	}
	f.ask(t, http.MethodGet, f.path(""), nil, http.StatusOK, &saved)
	got := saved.Revisions[0].Parameters
	if len(got) != 1 || got[0]["source"] != "device_name" || got[0]["value"] != "" {
		t.Fatalf("saved parameters = %v", got)
	}
}
