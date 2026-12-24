package enrolissuer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// proofStage stands in for the console API and the Docker host that
// docs/runbooks/external-ca-proof.sh talks to: a built-in issuer and two
// enrolled devices, one a page. No renewal is due. The fleet's second page has
// a Mac, "agent", whose enrolment is the third: the enrolment list leaves out a
// Mac that is matched to its agent.
type proofStage struct {
	// replies overrides the answer to a request, by method and address.
	replies map[string]proofReply
	// docker is the body of the docker command on the host.
	docker string

	mu      sync.Mutex
	changes []string
}

type proofReply struct {
	code int
	body string
}

const (
	proofEnrolments = "GET /api/v1/mdm/enrolments"
	proofLaterPage  = proofEnrolments + "?cursor=later"
	proofDisabled   = proofEnrolments + "?state=disabled"
	proofActivation = "POST /api/v1/mdm/enrolment-issuer/external/activation"
	proofSettings   = "GET /api/v1/settings/runtime"
	proofFleet      = "GET /api/v1/devices"
	proofFleetLater = proofFleet + "?cursor=later"
	proofMatched    = proofFleet + "/agent/mdm"
)

// proofDevice is the detail of one enrolment, as far as the script reads it.
func proofDevice(kind, state, identity string, left time.Duration) proofReply {
	return proofReply{code: http.StatusOK, body: fmt.Sprintf(`{"enrolment":{"enrolmentId":"second","state":%q,"enrolmentType":%q,"serialNumber":"SERIAL-2"},"identity":{"state":%q,"expiresAt":%q}}`,
		state, kind, identity, time.Now().Add(left).UTC().Format(time.RFC3339Nano))}
}

func proofRenewalDays(days int) proofReply {
	return proofReply{code: http.StatusOK, body: fmt.Sprintf(`{"settings":[{"key":"other","value":"x"},{"key":"mdm.enrolment.identityRenewalDays","value":%d}]}`, days)}
}

func (stage *proofStage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	request := r.Method + " " + r.URL.RequestURI()
	_, _ = io.Copy(io.Discard, r.Body)
	if r.Method != http.MethodGet {
		stage.mu.Lock()
		stage.changes = append(stage.changes, request)
		stage.mu.Unlock()
	}
	const year = 365 * 24 * time.Hour
	reply, ok := stage.replies[request]
	stage.mu.Lock()
	activated := slices.Contains(stage.changes, proofActivation)
	stage.mu.Unlock()
	switch {
	case ok:
	case request == proofActivation:
		reply = proofReply{code: http.StatusOK, body: `{"result":"ok","issuer":{"state":"active"}}`}
	case activated && request == "GET /api/v1/mdm/enrolment-issuer":
		reply = proofReply{code: http.StatusOK, body: `{"newIdentities":{"scep":"external"},"active":{"displayName":"Lab device CA"}}`}
	case request == proofSettings:
		reply = proofRenewalDays(90)
	case request == proofEnrolments+"/first":
		reply = proofReply{code: http.StatusOK, body: strings.NewReplacer("second", "first", "SERIAL-2", "SERIAL-1").Replace(proofDevice("device", "active", "current", year).body)}
	case request == proofEnrolments+"/second":
		reply = proofDevice("device", "active", "current", year)
	case request == proofEnrolments+"/third":
		reply = proofReply{code: http.StatusOK, body: strings.NewReplacer("second", "third", "SERIAL-2", "SERIAL-4").Replace(proofDevice("device", "active", "current", year).body)}
	default:
		reply.code = http.StatusOK
		reply.body, ok = map[string]string{
			"GET /api/v1/mdm/enrolment-issuer": `{"newIdentities":{"scep":"built-in"},"active":null}`,
			proofEnrolments:                    `{"enrolments":[{"enrolmentId":"first","serialNumber":"SERIAL-1"}],"nextCursor":"later"}`,
			proofLaterPage:                     `{"enrolments":[{"enrolmentId":"second","serialNumber":"SERIAL-2"}]}`,
			proofDisabled:                      `{"enrolments":[]}`,
			proofFleet:                         `{"items":[{"id":"plain","mdmEnrolment":null}],"nextCursor":"later"}`,
			proofFleetLater:                    `{"items":[{"id":"agent","mdmEnrolment":{"status":"enrolled"}}],"nextCursor":null}`,
			proofMatched:                       `{"mdm":{"declarative":{"channels":[{"channel":"device","enrolmentId":"third"},{"channel":"user","enrolmentId":"person"}]}}}`,
		}[request]
		if !ok && r.Method != http.MethodGet {
			reply.body, ok = "{}", true
		}
		if !ok {
			reply = proofReply{code: http.StatusNotFound}
		}
	}
	w.WriteHeader(reply.code)
	_, _ = io.WriteString(w, reply.body)
}

// run gives the script one command and answers its exit code, its standard
// output and the requests it sent that change something.
func (stage *proofStage) run(t *testing.T, command, input string) (code int, stdout, stderr string, changes []string) {
	t.Helper()
	server := httptest.NewServer(stage)
	defer server.Close()
	directory := t.TempDir()
	put := func(name, content string, mode os.FileMode) string {
		t.Helper()
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	put("ssh", "#!/usr/bin/env bash\nif [ \"$1\" = -G ]; then echo 'hostname 127.0.0.1'; else exec bash -s; fi\n", 0o700)
	put("docker", "#!/usr/bin/env bash\n"+stage.docker+"\n", 0o700)

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	script := exec.CommandContext(ctx, "bash", "../../../docs/runbooks/external-ca-proof.sh", command) // #nosec G204 -- the repository's own script and a fixed command.
	script.Env = append(os.Environ(),
		"PATH="+directory+string(os.PathListSeparator)+os.Getenv("PATH"),
		"BREWMDM_PROOF_ORIGIN="+server.URL,
		"BREWMDM_PROOF_CREDENTIAL="+put("credential", "synthetic", 0o600),
		"BREWMDM_PROOF_ACCESS_ENV="+put("access.env", "CF_ACCESS_CLIENT_ID=synthetic\nCF_ACCESS_CLIENT_SECRET=synthetic\n", 0o600),
		"BREWMDM_PROOF_HOST=docker-host", "BREWMDM_PROOF_STATE="+filepath.Join(directory, "state"),
	)
	var out, problems strings.Builder
	script.Stdin, script.Stdout, script.Stderr = strings.NewReader(input), &out, &problems
	var exit *exec.ExitError
	if err := script.Run(); err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	stage.mu.Lock()
	defer stage.mu.Unlock()
	return script.ProcessState.ExitCode(), out.String(), problems.String(), stage.changes
}

// The proof points a shared stage at a throwaway CA, so a command that could
// not read something must stop: it reports nothing and changes nothing.
func TestExternalCAProofScriptStopsOnAFailedRequest(t *testing.T) {
	t.Parallel()
	const issuer = "GET /api/v1/mdm/enrolment-issuer"
	unavailable := proofReply{code: http.StatusServiceUnavailable}
	for name, row := range map[string]struct {
		command, input string
		replies        map[string]proofReply
		docker         string
	}{
		"preflight without the issuer":                      {command: "preflight", replies: map[string]proofReply{issuer: unavailable}},
		"preflight without the enrolment list":              {command: "preflight", replies: map[string]proofReply{proofEnrolments: unavailable}},
		"preflight without a later page":                    {command: "preflight", replies: map[string]proofReply{proofLaterPage: unavailable}},
		"preflight without one enrolment":                   {command: "preflight", replies: map[string]proofReply{proofEnrolments + "/second": unavailable}},
		"preflight with an unreadable list":                 {command: "preflight", replies: map[string]proofReply{proofEnrolments: {code: http.StatusOK, body: "<html>"}}},
		"preflight with an unreadable enrolment":            {command: "preflight", replies: map[string]proofReply{proofEnrolments + "/second": {code: http.StatusOK, body: "<html>"}}},
		"preflight without the disabled enrolments":         {command: "preflight", replies: map[string]proofReply{proofDisabled: unavailable}},
		"preflight without the fleet":                       {command: "preflight", replies: map[string]proofReply{proofFleetLater: unavailable}},
		"preflight without a matched Mac":                   {command: "preflight", replies: map[string]proofReply{proofMatched: unavailable}},
		"preflight without the renewal setting":             {command: "preflight", replies: map[string]proofReply{proofSettings: {code: http.StatusOK, body: `{"settings":[]}`}}},
		"find without a later page":                         {command: "find", input: "SERIAL-1", replies: map[string]proofReply{proofLaterPage: unavailable}},
		"retire without an enrolment found":                 {command: "retire"},
		"restore without the issuer":                        {command: "restore", replies: map[string]proofReply{issuer: unavailable}},
		"configure without the CA's challenge":              {command: "configure", docker: `case $* in *challenge*) exit 1 ;; *) echo chain ;; esac`},
		"remove the CA without the issuer":                  {command: "ca-down", replies: map[string]proofReply{issuer: unavailable}},
		"remove the CA without an answer from Docker":       {command: "ca-down", docker: "exit 1"},
		"check the CA's port without an answer from Docker": {command: "ca-private", docker: `case $1 in port) exit 1 ;; *) printf '%s\n' brewmdm-lab-ca brewmdm-preprod-control-plane ;; esac`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stage := &proofStage{replies: row.replies, docker: row.docker}
			code, stdout, stderr, changes := stage.run(t, row.command, row.input)
			if code == 0 || stdout != "" || len(changes) != 0 {
				t.Fatalf("%q went on after a failed request: exit %d, output %q, changes %q, errors %q", row.command, code, stdout, changes, stderr)
			}
		})
	}
}

// Every device the renewal sweep could move to the throwaway CA before the
// proof ends must stop it. The states are those of deviceread.EnrolmentIdentity
// and the rules those of enrol.IdentityRenewal.Sweep.
func TestExternalCAProofScriptRefusesADeviceThatCouldRenew(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	one := func(request string, reply proofReply) map[string]proofReply {
		return map[string]proofReply{request: reply}
	}
	second, third := proofEnrolments+"/second", proofEnrolments+"/third"
	for name, replies := range map[string]map[string]proofReply{
		"due":                             one(second, proofDevice("device", "active", "due", 60*day)),
		"pending":                         one(second, proofDevice("device", "active", "pending", 60*day)),
		"failed, and tried again daily":   one(second, proofDevice("device", "active", "failed", 60*day)),
		"due before the proof ends":       one(second, proofDevice("device", "active", "current", 90*day+12*time.Hour)),
		"external, past half of its life": one(second, proofDevice("device", "active", "current", 31*day)),
		"due under a longer window":       {second: proofDevice("device", "active", "current", 150*day), proofSettings: proofRenewalDays(180)},
		"in a state the script lacks":     one(second, proofDevice("device", "active", "new-state", 300*day)),
		"without a readable expiry":       one(second, proofReply{code: http.StatusOK, body: `{"enrolment":{"state":"active","enrolmentType":"device"},"identity":{"state":"current"}}`}),
		"disabled, and may come back": {
			proofDisabled:            {code: http.StatusOK, body: `{"enrolments":[{"enrolmentId":"off"}]}`},
			proofEnrolments + "/off": proofDevice("device", "disabled", "unavailable", 60*day),
		},
		"matched to an agent":              one(third, proofDevice("device", "active", "due", 60*day)),
		"matched, with no enrolment shown": one(proofMatched, proofReply{code: http.StatusOK, body: `{"mdm":{"declarative":{"channels":[]}}}`}),
		"matched to more than one channel": one(proofFleetLater, proofReply{code: http.StatusOK, body: `{"items":[{"id":"agent","mdmEnrolment":{"status":"ambiguous"}}]}`}),
	} {
		for _, command := range []string{"preflight", "activate"} {
			t.Run(command+"/"+name, func(t *testing.T) {
				t.Parallel()
				stage := &proofStage{replies: replies}
				code, stdout, stderr, changes := stage.run(t, command, "")
				if code == 0 || stdout != "" || len(changes) != 0 {
					t.Fatalf("%q ignored a device that could renew from the throwaway CA: exit %d, output %q, changes %q, errors %q", command, code, stdout, changes, stderr)
				}
			})
		}
	}
}

// Activation repeats the check and says when the proof must end.
func TestExternalCAProofScriptActivatesUntilAStatedTime(t *testing.T) {
	t.Parallel()
	stage := &proofStage{}
	code, stdout, stderr, changes := stage.run(t, "activate", "")
	stated := regexp.MustCompile(`before (\S+Z)\n`).FindStringSubmatch(stdout)
	if code != 0 || len(stated) != 2 || !slices.Equal(changes, []string{proofActivation}) {
		t.Fatalf("activation states no end: exit %d, output %q, errors %q, changes %q", code, stdout, stderr, changes)
	}
	end, err := time.Parse(time.RFC3339, stated[1])
	if left := time.Until(end); err != nil || left > 24*time.Hour || left < 23*time.Hour {
		t.Fatalf("the proof ends at %q, want 24 hours from now: %v", stated[1], err)
	}
}

// A device the sweep never picks does not stop the proof.
func TestExternalCAProofScriptAllowsADeviceThatCannotRenew(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	for name, reply := range map[string]proofReply{
		"renewal starts after the proof":      proofDevice("device", "active", "current", 92*day),
		"already expired":                     proofDevice("device", "active", "expired", -day),
		"no replacement profile can be sent":  proofDevice("device", "active", "unavailable", 60*day),
		"User Enrollment":                     proofDevice("user-enrollment-device", "active", "due", 60*day),
		"no identity":                         {code: http.StatusOK, body: `{"enrolment":{"state":"active","enrolmentType":"device"}}`},
		"checked out since the list was read": {code: http.StatusOK, body: `{"enrolment":{"state":"checked-out","enrolmentType":"device"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stage := &proofStage{replies: map[string]proofReply{proofEnrolments + "/second": reply}}
			code, stdout, stderr, _ := stage.run(t, "preflight", "")
			if code != 0 || !strings.HasPrefix(stdout, "ready: the built-in CA is the issuer") {
				t.Fatalf("exit %d, output %q, errors %q", code, stdout, stderr)
			}
		})
	}
}

// With every answer in hand the same commands read both pages.
func TestExternalCAProofScriptReadsEveryEnrolment(t *testing.T) {
	t.Parallel()
	for name, row := range map[string]struct {
		command, input string
		code           int
		output         string
	}{
		"nothing due":                    {command: "preflight", output: "ready: the built-in CA is the issuer"},
		"a device on the second page":    {command: "find", input: "SERIAL-2\n", output: `"identity": "current"`},
		"a Mac matched to its agent":     {command: "find", input: "SERIAL-4\n", output: `"identity": "current"`},
		"an unknown device":              {command: "find", input: "SERIAL-3\n", code: 1, output: "does not match exactly one active enrolment"},
		"the built-in CA already in use": {command: "restore", output: "nothing to restore"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stage := &proofStage{}
			code, stdout, stderr, changes := stage.run(t, row.command, row.input)
			if code != row.code || !strings.Contains(fmt.Sprint(stdout, stderr), row.output) || len(changes) != 0 {
				t.Fatalf("exit %d, output %q, errors %q, changes %q", code, stdout, stderr, changes)
			}
		})
	}
}
