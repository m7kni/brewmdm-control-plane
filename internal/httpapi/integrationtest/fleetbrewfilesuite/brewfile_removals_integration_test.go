package fleetbrewfilesuite

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Use the real browser session store, including double-submit credentials,
// on the console activation path. Only synthetic fixture credentials are used.
func removalBrowserCredentials(f *fleetApplyFixture) auth.SessionCredentials {
	f.t.Helper()
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, f.owner.ID, token[:], csrf[:]); err != nil {
		f.t.Fatal(err)
	}
	return credentials
}

func removalSpec(name string, packages ...string) map[string]any {
	entries := []any{}
	for _, value := range packages {
		kind := "brew"
		if prefix, rest, ok := strings.Cut(value, ":"); ok {
			kind, value = prefix, rest
		}
		entries = append(entries, map[string]any{"kind": kind, "value": value})
	}
	return map[string]any{"name": name, "entries": entries, "authoritative": false}
}

func requireRemovalPolicy(t *testing.T, f *fleetApplyFixture, revision int64, authoritative bool) {
	t.Helper()
	var raw []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT canonical_payload FROM policy_baselines WHERE revision=$1`, revision).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var payload protocol.EffectivePolicyPayloadV2
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	want := []string{"homebrew/core/jq", "homebrew/core/wget"}
	wantAllowed := []string{}
	wantCasks := []string{"homebrew/cask/iterm2"}
	wantCaskAllowed := []string{}
	if authoritative {
		wantAllowed = want
		wantCaskAllowed = wantCasks
	}
	if !reflect.DeepEqual(payload.Casks.Required, wantCasks) || !reflect.DeepEqual(payload.Casks.Allowed, wantCaskAllowed) || payload.AllowedTaps == nil || !reflect.DeepEqual(*payload.AllowedTaps, []string{"acme/shared"}) {
		t.Fatalf("dropped cask/tap survives or overlap lost: casks=%+v taps=%v", payload.Casks, payload.AllowedTaps)
	}
	if !reflect.DeepEqual(payload.Formulae.Required, want) || !reflect.DeepEqual(payload.Formulae.Allowed, wantAllowed) {
		t.Fatalf("dropped git survives or shared jq lost: required=%v allowed=%v", payload.Formulae.Required, payload.Formulae.Allowed)
	}
	f.requireSignedRevisions(revision, revision)
}

func TestBrewfileConsoleActivationRemovesDroppedDeclarations(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	f.endpoint()
	service := brewfile.NewService(f.h.ApplicationPool(), f.policy)
	credentials := removalBrowserCredentials(f)
	router := chi.NewRouter()
	if err := httpapi.MountBrewfileRoutes(router, &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: endpointTestOrigin}); err != nil {
		t.Fatal(err)
	}
	activate := func(id string, expected int) []byte {
		t.Helper()
		request := endpointSecretOwnerRequest(http.MethodPost, "/api/v1/brewfiles/"+id+"/activate", fmt.Sprintf(`{"expectedRevision":%d}`, expected))
		request.Header.Del("Cookie")
		addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
		request.Header.Set("Idempotency-Key", fmt.Sprintf("removal-console-key-%d", expected))
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != 200 {
			t.Fatalf("activate=%d %s", response.Code, response.Body.String())
		}
		return response.Body.Bytes()
	}
	first, err := service.Create(f.ctx, f.owner, brewfile.CreateInput{Name: "Tools", Source: "brew \"git\"\nbrew \"jq\"\nbrew \"wget\"\ncask \"vlc\"\ncask \"iterm2\"\ntap \"acme/tools\"\ntap \"acme/shared\"\n", Authoritative: true})
	if err != nil {
		t.Fatal(err)
	}
	shared, err := service.Create(f.ctx, f.owner, brewfile.CreateInput{Name: "Shared", Source: "brew \"jq\"\ncask \"iterm2\"\ntap \"acme/shared\"\n", Authoritative: true})
	if err != nil {
		t.Fatal(err)
	}
	activate(first.ID, 0)
	activate(shared.ID, 1)
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := service.UpdateTx(f.ctx, tx, uuid.MustParse(f.owner.UserID), uuid.MustParse(first.ID), brewfile.CreateInput{Name: "Tools", Source: "brew \"wget\"\n", Authoritative: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	activate(first.ID, 2)
	requireRemovalPolicy(t, f, 3, true)
	// Replaying an old activation after a new draft edit must not manufacture
	// published-source custody for that draft.
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := service.UpdateTx(f.ctx, tx, uuid.MustParse(f.owner.UserID), uuid.MustParse(first.ID), brewfile.CreateInput{Name: "Tools", Source: "brew \"curl\"\nbrew \"wget\"\n", Authoritative: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var replay brewfile.ActivationReceipt
	if err := json.Unmarshal(activate(first.ID, 2), &replay); err != nil || replay.Policy.Status != "replayed" || replay.Policy.Revision != 3 {
		t.Fatalf("console replay=%+v err=%v", replay, err)
	}
	var authored, compiled int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT configuration_revision,compiled_policy_revision FROM brewfiles WHERE id=$1`, first.ID).Scan(&authored, &compiled); err != nil || authored != 3 || compiled != 3 {
		t.Fatalf("authored=%d compiled=%d err=%v", authored, compiled, err)
	}
	var published []byte
	var publishedConfig, publishedPolicy int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT source,configuration_revision,policy_revision FROM brewfile_policy_contributions WHERE brewfile_id=$1`, first.ID).Scan(&published, &publishedConfig, &publishedPolicy); err != nil || string(published) != "brew \"wget\"\n" || publishedConfig != 2 || publishedPolicy != 3 {
		t.Fatalf("replay forged publication: source=%q config=%d policy=%d err=%v", published, publishedConfig, publishedPolicy, err)
	}

}

func TestFleetConfigApplyRemovesDroppedBrewfileDeclarations(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	f.endpoint()
	scope := fleetconfig.Scope{Mode: "complete"}
	initial := f.bundle(scope, applyResource{"Brewfile", "tools", removalSpec("Tools", "git", "jq", "wget", "cask:vlc", "cask:iterm2", "tap:acme/tools", "tap:acme/shared")}, applyResource{"Brewfile", "shared", removalSpec("Shared", "jq", "cask:iterm2", "tap:acme/shared")})
	response := f.post("apply", f.apply.Secret, "removal-initial-key", applyBody(initial, f.planOf(initial)), nil)
	if response.Code != 200 {
		t.Fatalf("initial apply=%d %s", response.Code, response.Body.String())
	}
	desired := f.bundle(scope, applyResource{"Brewfile", "tools", removalSpec("Tools", "wget")}, applyResource{"Brewfile", "shared", removalSpec("Shared", "jq", "cask:iterm2", "tap:acme/shared")})
	plan := f.planOf(desired)
	var wire struct {
		Entries []struct {
			Key     string                         `json:"key"`
			Removed []struct{ Kind, Value string } `json:"removedEntries"`
		} `json:"entries"`
	}
	raw, _ := json.Marshal(plan)
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	for _, entry := range wire.Entries {
		if entry.Key == "tools" && !reflect.DeepEqual(entry.Removed, []struct{ Kind, Value string }{{"brew", "homebrew/core/git"}, {"brew", "homebrew/core/jq"}, {"cask", "homebrew/cask/iterm2"}, {"cask", "homebrew/cask/vlc"}, {"tap", "acme/shared"}, {"tap", "acme/tools"}}) {
			t.Fatalf("plan omits dropped declarations: %s", raw)
		}
	}
	body := applyBody(desired, plan)
	response = f.post("apply", f.apply.Secret, "removal-updated-key", body, nil)
	if response.Code != 200 {
		t.Fatalf("updated apply=%d %s", response.Code, response.Body.String())
	}
	receipt := append([]byte(nil), response.Body.Bytes()...)
	requireRemovalPolicy(t, f, 2, false)
	replay := f.post("apply", f.apply.Secret, "removal-updated-key", body, nil)
	if replay.Code != 200 || replay.Header().Get("Idempotency-Replayed") != "true" || !bytes.Equal(receipt, replay.Body.Bytes()) {
		t.Fatalf("replay=%d %s", replay.Code, replay.Body.String())
	}
	var got fleetconfig.ApplyReceipt
	if err := json.Unmarshal(receipt, &got); err != nil {
		t.Fatal(err)
	}
	if got.SourceRevision != plan.SourceRevision || got.PlanDigest != plan.PlanDigest || got.TokenID != f.apply.Token.ID || len(got.Mutations) != 1 || got.Mutations[0].PolicyRevision == nil || *got.Mutations[0].PolicyRevision != 2 || *got.Mutations[0].ObservedRevision != 1 || *got.Mutations[0].ResultingRevision != 2 {
		t.Fatalf("custody receipt=%+v", got)
	}
	for _, entry := range f.planOf(desired).Entries {
		if entry.Action != "noop" {
			t.Fatalf("not converged: %+v", entry)
		}
	}
	// An explicitly present empty resource drops the final declaration, while
	// the separately published shared Brewfile still retains its declarations.
	empty := f.bundle(scope, applyResource{"Brewfile", "tools", removalSpec("Tools")}, applyResource{"Brewfile", "shared", removalSpec("Shared", "jq", "cask:iterm2", "tap:acme/shared")})
	emptyPlan := f.planOf(empty)
	response = f.post("apply", f.apply.Secret, "removal-empty-tools-key", applyBody(empty, emptyPlan), nil)
	if response.Code != http.StatusOK {
		t.Fatalf("empty apply=%d %s", response.Code, response.Body.String())
	}
	var emptyPolicy []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT canonical_payload FROM policy_baselines WHERE revision=3`).Scan(&emptyPolicy); err != nil {
		t.Fatal(err)
	}
	var afterEmpty protocol.EffectivePolicyPayloadV2
	if err := json.Unmarshal(emptyPolicy, &afterEmpty); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(afterEmpty.Formulae.Required, []string{"homebrew/core/jq"}) || !reflect.DeepEqual(afterEmpty.Casks.Required, []string{"homebrew/cask/iterm2"}) || afterEmpty.AllowedTaps == nil || !reflect.DeepEqual(*afterEmpty.AllowedTaps, []string{"acme/shared"}) {
		t.Fatalf("empty publication lost overlap or kept final declaration: %+v", afterEmpty)
	}
	f.requireSignedRevisions(3, 3)
	exportBody, err := json.Marshal(fleetconfig.ExportRequest{SourceRevision: emptyPlan.SourceRevision, Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	exported := f.post("export", f.export.Secret, "", exportBody, nil)
	if exported.Code != http.StatusOK {
		t.Fatalf("empty export=%d %s", exported.Code, exported.Body.String())
	}
	var exportedTree fleetconfig.ExportResponse
	if err := json.Unmarshal(exported.Body.Bytes(), &exportedTree); err != nil {
		t.Fatal(err)
	}
	planBody, err := json.Marshal(fleetconfig.PlanRequest{Root: exportedTree.Root, Files: exportedTree.Files})
	if err != nil {
		t.Fatal(err)
	}
	replanned := f.post("plan", f.plan.Secret, "", planBody, nil)
	if replanned.Code != http.StatusOK {
		t.Fatalf("empty round trip=%d %s", replanned.Code, replanned.Body.String())
	}
	var roundTrip fleetconfig.Plan
	if err := json.Unmarshal(replanned.Body.Bytes(), &roundTrip); err != nil {
		t.Fatal(err)
	}
	for _, entry := range roundTrip.Entries {
		if entry.Action != "noop" {
			t.Fatalf("empty export does not round trip: %+v", entry)
		}
	}
}

// Missing publication custody models a pre-cutover row. A mutable draft cannot
// be substituted for its unknown published declarations or former selector.
func TestBrewfileRemovalRefusesUnqualifiedPublication(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	scope := fleetconfig.Scope{Mode: "complete"}
	initial := f.bundle(scope, applyResource{"Brewfile", "tools", removalSpec("Tools", "git", "wget")}, applyResource{"Brewfile", "unknown", removalSpec("Unknown", "jq")})
	response := f.post("apply", f.apply.Secret, "unknown-initial-key", applyBody(initial, f.planOf(initial)), nil)
	if response.Code != 200 {
		t.Fatalf("initial=%d %s", response.Code, response.Body.String())
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM brewfile_policy_contributions WHERE brewfile_id=(SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key='unknown')`); err != nil {
		t.Fatal(err)
	}
	desired := f.bundle(scope, applyResource{"Brewfile", "tools", removalSpec("Tools", "wget")}, applyResource{"Brewfile", "unknown", removalSpec("Unknown", "jq")})
	before := f.witness("")
	response = f.post("apply", f.apply.Secret, "unknown-removal-key", applyBody(desired, f.planOf(desired)), nil)
	requireApplyError(t, response, 409, "resource-conflict")
	if after := f.witness(""); after != before {
		t.Fatal("unqualified removal left domain or publication writes")
	}
	// A fresh additive publication still records truthful custody alongside an
	// unrelated unknown row, so the cutover gap does not prevent ordinary work.
	fresh := f.bundle(scope, applyResource{"Brewfile", "fresh", removalSpec("Fresh", "curl")})
	response = f.post("apply", f.apply.Secret, "unknown-additive-key", applyBody(fresh, f.planOf(fresh)), nil)
	if response.Code != 200 {
		t.Fatalf("fresh=%d %s", response.Code, response.Body.String())
	}
	var matching bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT c.source=b.source AND c.configuration_revision=b.configuration_revision AND c.policy_revision=b.compiled_policy_revision FROM brewfiles b JOIN brewfile_policy_contributions c ON c.brewfile_id=b.id JOIN fleet_config_resource_keys k ON k.resource_id=b.id WHERE k.resource_key='fresh'`).Scan(&matching); err != nil || !matching {
		t.Fatalf("fresh custody=%v err=%v", matching, err)
	}
	// Republishing the unknown row itself also fails closed at the console
	// boundary, rather than guessing that its current draft was published.
	var id string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key='unknown'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	credentials := removalBrowserCredentials(f)
	router := chi.NewRouter()
	if err := httpapi.MountBrewfileRoutes(router, &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: brewfile.NewService(f.h.ApplicationPool(), f.policy), ExpectedOrigin: endpointTestOrigin}); err != nil {
		t.Fatal(err)
	}
	request := endpointSecretOwnerRequest(http.MethodPost, "/api/v1/brewfiles/"+id+"/activate", `{"expectedRevision":2}`)
	request.Header.Del("Cookie")
	addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
	request.Header.Set("Idempotency-Key", "unknown-console-key")
	// Browser authentication legitimately touches its session timestamps in
	// a separate transaction. Publication, custody and audit rows must not move.
	publicationWitness := func() string {
		return f.witness("brewfile") + f.witness("policy_") + f.witness("fleet_config_") + f.witness("audit_")
	}
	before = publicationWitness()
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict {
		t.Fatalf("unknown console=%d %s", response.Code, response.Body.String())
	}
	if after := publicationWitness(); after != before {
		t.Fatal("unknown console republish changed publication or custody")
	}
}

func TestBrewfileRetargetRefusesOrphanedFleetContribution(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	group := f.consoleGroup("Retarget group", f.endpoint())
	scope := fleetconfig.Scope{Mode: "complete"}
	initial := f.bundle(scope, applyResource{"Brewfile", "tools", removalSpec("Tools", "git")})
	response := f.post("apply", f.apply.Secret, "retarget-initial-key", applyBody(initial, f.planOf(initial)), nil)
	if response.Code != 200 {
		t.Fatalf("initial=%d %s", response.Code, response.Body.String())
	}
	scoped := removalSpec("Tools", "git")
	scoped["target"] = map[string]any{"kind": "StaticGroup", "key": "imported-staticgroup-" + group, "revision": 1, "priority": 10}
	desired := f.bundle(scope, applyResource{"Brewfile", "tools", scoped})
	before := f.witness("")
	response = f.post("apply", f.apply.Secret, "retarget-scoped-key", applyBody(desired, f.planOf(desired)), nil)
	requireApplyError(t, response, 409, "resource-conflict")
	if after := f.witness(""); after != before {
		t.Fatal("retarget orphaned fleet publication or changed its custody")
	}
}

// Retained same-selector declarations must be compiled into the new scoped
// policy, even when the current fleet baseline is empty. A subtraction veto
// alone cannot retain a package which is absent from that baseline.
func TestBrewfileScopedPublicationRetainsQualifiedDeclarations(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	deviceID := f.endpoint()
	token := []byte("scoped-contribution-device-token")
	tokenDigest := sha256.Sum256(token)
	keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `
		INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($2,$1,1,$3,'active',clock_timestamp());
		INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($4,$1,$2,$5,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp());
		INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($6,$1,$2,$4,$7,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, pgx.QueryExecModeSimpleProtocol, deviceID, keyID, []byte("scoped contribution fixture key"), challengeID, []byte("scoped fixture challenge"), sessionID, tokenDigest[:]); err != nil {
		t.Fatal(err)
	}
	group := f.consoleGroup("Selected", deviceID)
	otherGroup := f.consoleGroup("Other", f.endpoint())
	spec := func(name, group string, packages ...string) map[string]any {
		s := removalSpec(name, packages...)
		s["target"] = map[string]any{"kind": "StaticGroup", "key": "imported-staticgroup-" + group, "revision": 1, "priority": 10}
		return s
	}
	publish := func(key string, resources ...applyResource) ([]byte, *httptest.ResponseRecorder) {
		t.Helper()
		bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, resources...)
		body := applyBody(bundle, f.planOf(bundle))
		response := f.post("apply", f.apply.Secret, key, body, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("publication=%d %s", response.Code, response.Body.String())
		}
		return body, response
	}
	effective := func(want []string) {
		t.Helper()
		digest := sha256.Sum256(token)
		raw, err := f.policy.Effective(f.ctx, endpoint.SessionTokenDigest(digest[:]))
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := protocol.DecodeEffectivePolicyTransportV2(raw)
		if err != nil || !reflect.DeepEqual(decoded.Payload.Formulae.Required, want) {
			t.Fatalf("effective policy lost retained declaration or crossed selectors: required=%v want=%v err=%v", decoded.Payload.Formulae.Required, want, err)
		}
		var persisted []byte
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT b.canonical_payload FROM policy_effective_bundles e JOIN policy_baselines b ON b.revision=e.baseline_revision WHERE e.device_id=$1 ORDER BY e.effective_revision DESC LIMIT 1`, deviceID).Scan(&persisted); err != nil {
			t.Fatal(err)
		}
		var payload protocol.EffectivePolicyPayloadV2
		if err := json.Unmarshal(persisted, &payload); err != nil || !reflect.DeepEqual(payload.Formulae.Required, want) {
			t.Fatalf("persisted effective=%s err=%v", persisted, err)
		}
	}
	publish("scoped-overlap-initial", applyResource{"Brewfile", "a", spec("A", group, "git")}, applyResource{"Brewfile", "b", spec("B", group, "git")}, applyResource{"Brewfile", "other", spec("Other", otherGroup, "git", "jq")})
	effective([]string{"homebrew/core/git"})
	publish("scoped-overlap-empty-a", applyResource{"Brewfile", "a", spec("A", group)})
	effective([]string{"homebrew/core/git"})
	publish("scoped-overlap-restore-a", applyResource{"Brewfile", "a", spec("A", group, "git")})
	var retainedID string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key='b'`).Scan(&retainedID); err != nil {
		t.Fatal(err)
	}
	// The qualified source stays git while the unpublished draft says curl.
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := f.brews.UpdateTx(f.ctx, tx, uuid.MustParse(f.owner.UserID), uuid.MustParse(retainedID), brewfile.CreateInput{Name: "B", Source: "brew \"curl\"\n", TargetGroup: &brewfile.TargetGroup{GroupID: group, Revision: 1, Priority: 10}})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	publish("scoped-overlap-published-b", applyResource{"Brewfile", "a", spec("A", group)})
	effective([]string{"homebrew/core/git"})
	// Once the last same-selector source drops git, a different group's
	// declaration must neither retain git here nor introduce its jq package.
	publish("scoped-overlap-empty-b", applyResource{"Brewfile", "b", spec("B", group)})
	effective([]string{})
	// A retained authoritative publication must keep its admission constraint
	// when a different non-authoritative source at the selector is published.
	checkAdmission := func(label string, authoritative bool) {
		t.Helper()
		digest := sha256.Sum256(token)
		raw, err := f.policy.Effective(f.ctx, endpoint.SessionTokenDigest(digest[:]))
		if err != nil {
			t.Fatal(err)
		}
		admitted, err := protocol.DecodeEffectivePolicyTransportV2(raw)
		want := protocol.EffectivePolicyAdmissionV2Open
		if authoritative {
			want = protocol.EffectivePolicyAdmissionV2Allowlist
		}
		if err != nil || admitted.Payload.Formulae.Admission != want || admitted.Payload.Casks.Admission != want {
			t.Fatalf("%s publication admission formulae=%v casks=%v want=%v err=%v", label, admitted.Payload.Formulae.Admission, admitted.Payload.Casks.Admission, want, err)
		}
		if authoritative && !reflect.DeepEqual(admitted.Payload.Formulae.Allowed, admitted.Payload.Formulae.Required) {
			t.Fatalf("%s admitted packages=%v required=%v", label, admitted.Payload.Formulae.Allowed, admitted.Payload.Formulae.Required)
		}
		t.Logf("%s publication admission=%s", label, admitted.Payload.Formulae.Admission)
	}
	enforcedB := spec("B", group, "git")
	enforcedB["authoritative"] = true
	body, applied := publish("scoped-mode-authoritative-b", applyResource{"Brewfile", "b", enforcedB})
	beforeReplay := f.witness("")
	replayed := f.post("apply", f.apply.Secret, "scoped-mode-authoritative-b", body, nil)
	if replayed.Code != http.StatusOK || replayed.Header().Get("Idempotency-Replayed") != "true" || !bytes.Equal(replayed.Body.Bytes(), applied.Body.Bytes()) || f.witness("") != beforeReplay {
		t.Fatalf("publication-mode replay changed receipt or custody: %d %s", replayed.Code, replayed.Body.String())
	}
	var acceptedMode bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT c.authoritative AND c.source=b.source AND c.configuration_revision=b.configuration_revision AND c.policy_revision=b.compiled_policy_revision FROM brewfile_policy_contributions c JOIN brewfiles b ON b.id=c.brewfile_id WHERE b.id=$1`, retainedID).Scan(&acceptedMode); err != nil || !acceptedMode {
		t.Fatalf("accepted mode custody=%v err=%v", acceptedMode, err)
	}
	checkAdmission("initial authoritative", true)
	publish("scoped-mode-nonauthoritative-a", applyResource{"Brewfile", "a", spec("A unchanged declarations", group)})
	checkAdmission("retained authoritative", true)
	// A draft mode flip cannot erase or manufacture accepted publication mode.
	flipDraft := func(authoritative bool) {
		t.Helper()
		if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := f.brews.UpdateTx(f.ctx, tx, uuid.MustParse(f.owner.UserID), uuid.MustParse(retainedID), brewfile.CreateInput{Name: "Unpublished B", Source: "brew \"curl\"\n", Authoritative: authoritative, TargetGroup: &brewfile.TargetGroup{GroupID: group, Revision: 1, Priority: 10}})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	flipDraft(false)
	publish("scoped-mode-draft-false", applyResource{"Brewfile", "a", spec("A after false draft", group)})
	checkAdmission("retained true despite false draft", true)
	effective([]string{"homebrew/core/git"})
	// An unqualified mode at a different selector cannot affect this one.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE brewfile_policy_contributions SET authoritative=NULL WHERE brewfile_id=(SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key='other')`); err != nil {
		t.Fatal(err)
	}
	publish("scoped-mode-published-false", applyResource{"Brewfile", "b", spec("B additive", group, "git")})
	checkAdmission("accepted false", false)
	flipDraft(true)
	publish("scoped-mode-draft-true", applyResource{"Brewfile", "a", spec("A after true draft", group)})
	checkAdmission("retained false despite true draft", false)
	effective([]string{"homebrew/core/git"})
	// Empty source still has accepted mode: removing the last declaration must
	// neither resurrect git from a draft nor discard an explicit allowlist.
	emptyB := spec("B empty authoritative", group)
	emptyB["authoritative"] = true
	publish("scoped-mode-last-removal", applyResource{"Brewfile", "b", emptyB})
	publish("scoped-mode-retained-empty", applyResource{"Brewfile", "a", spec("A after last removal", group)})
	checkAdmission("retained empty authoritative", true)
	effective([]string{})
	var count int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM policy_baselines`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	f.requireSignedRevisions(count, 0)
}

func TestBrewfileScopedRemovalRefusesUnqualifiedContribution(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	group := f.consoleGroup("Unknown selector", f.endpoint())
	spec := func(name string, packages ...string) map[string]any {
		s := removalSpec(name, packages...)
		s["target"] = map[string]any{"kind": "StaticGroup", "key": "imported-staticgroup-" + group, "revision": 1, "priority": 10}
		return s
	}
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "a", spec("A", "git")}, applyResource{"Brewfile", "unknown", spec("Unknown", "git")})
	response := f.post("apply", f.apply.Secret, "scoped-unknown-initial", applyBody(bundle, f.planOf(bundle)), nil)
	if response.Code != http.StatusOK {
		t.Fatalf("initial=%d %s", response.Code, response.Body.String())
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM brewfile_policy_contributions WHERE brewfile_id=(SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key='unknown')`); err != nil {
		t.Fatal(err)
	}
	bundle = f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "a", spec("A")})
	body := applyBody(bundle, f.planOf(bundle))
	before := f.witness("")
	response = f.post("apply", f.apply.Secret, "scoped-unknown-removal", body, nil)
	requireApplyError(t, response, http.StatusConflict, "resource-conflict")
	if f.witness("") != before {
		t.Fatal("unqualified scoped removal wrote publication, custody or audit")
	}
}

func TestBrewfileContributionFoldIsOrderIndependent(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	members := []brewfile.Set{{ID: uuid.NewString(), Source: "brew \"git\"\n", Authoritative: true}, {ID: uuid.NewString(), Source: "brew \"jq\"\n"}}
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		first, _, err := brewfile.CompilePublishedTx(f.ctx, tx, members)
		if err != nil {
			return err
		}
		second, _, err := brewfile.CompilePublishedTx(f.ctx, tx, []brewfile.Set{members[1], members[0]})
		if err != nil {
			return err
		}
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(second)
		if !bytes.Equal(a, b) || !reflect.DeepEqual(first.Formulae.Required, []string{"homebrew/core/git", "homebrew/core/jq"}) || !reflect.DeepEqual(first.Formulae.Allowed, []string{"homebrew/core/git", "homebrew/core/jq"}) {
			t.Fatalf("member order changed compiled policy: %s / %s", a, b)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	group := f.consoleGroup("Retained order", f.endpoint())
	retained := removalSpec("Retained", "git")
	retained["authoritative"] = true
	retained["target"] = map[string]any{"kind": "StaticGroup", "key": "imported-staticgroup-" + group, "revision": 1, "priority": 10}
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "retained", retained})
	response := f.post("apply", f.apply.Secret, "retained-order-initial", applyBody(bundle, f.planOf(bundle)), nil)
	if response.Code != http.StatusOK {
		t.Fatalf("initial=%d %s", response.Code, response.Body.String())
	}
	members = []brewfile.Set{{ID: uuid.NewString(), Source: "brew \"jq\"\n", TargetGroup: &brewfile.TargetGroup{GroupID: group, Revision: 1, Priority: 10}}, {ID: uuid.NewString(), Source: "brew \"wget\"\n", TargetGroup: &brewfile.TargetGroup{GroupID: group, Revision: 1, Priority: 10}}}
	if err := store.WithTx(f.ctx, f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		first, _, err := brewfile.CompilePublishedTx(f.ctx, tx, members)
		if err != nil {
			return err
		}
		second, _, err := brewfile.CompilePublishedTx(f.ctx, tx, []brewfile.Set{members[1], members[0]})
		if err != nil {
			return err
		}
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(second)
		want := []string{"homebrew/core/git", "homebrew/core/jq", "homebrew/core/wget"}
		if !bytes.Equal(a, b) || first.Formulae.Admission != protocol.EffectivePolicyAdmissionV2Allowlist || !reflect.DeepEqual(first.Formulae.Required, want) || !reflect.DeepEqual(first.Formulae.Allowed, want) {
			t.Fatalf("retained admission depends on member order or mode: %s / %s", a, b)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Even unchanged declarations may weaken scoped admission when historical mode
// or selector custody is missing. A draft mode is not a repair for that gap.
func TestBrewfileUnknownPublicationModeRefusesWeakening(t *testing.T) {
	t.Parallel()
	for _, missing := range []string{"mode", "snapshot"} {
		t.Run(missing, func(t *testing.T) {
			f := newFleetApplyFixture(t)
			group := f.consoleGroup("Unknown mode", f.endpoint())
			spec := func(name string, authoritative bool) map[string]any {
				s := removalSpec(name, "git")
				s["authoritative"] = authoritative
				s["target"] = map[string]any{"kind": "StaticGroup", "key": "imported-staticgroup-" + group, "revision": 1, "priority": 10}
				return s
			}
			bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "a", spec("A", false)}, applyResource{"Brewfile", "b", spec("B", true)})
			response := f.post("apply", f.apply.Secret, "unknown-mode-initial", applyBody(bundle, f.planOf(bundle)), nil)
			if response.Code != http.StatusOK {
				t.Fatalf("initial=%d %s", response.Code, response.Body.String())
			}
			query := `UPDATE brewfile_policy_contributions SET authoritative=NULL WHERE brewfile_id=(SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key='b')`
			if missing == "snapshot" {
				query = `DELETE FROM brewfile_policy_contributions WHERE brewfile_id=(SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key='b')`
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, query); err != nil {
				t.Fatal(err)
			}
			for _, candidate := range []struct {
				key  string
				mode bool
			}{{"a", false}, {"a", true}, {"b", false}, {"b", true}} {
				bundle = f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", candidate.key, spec("Changed "+candidate.key, candidate.mode)})
				body := applyBody(bundle, f.planOf(bundle))
				before := f.witness("")
				response = f.post("apply", f.apply.Secret, fmt.Sprintf("unknown-mode-%s-%t", candidate.key, candidate.mode), body, nil)
				requireApplyError(t, response, http.StatusConflict, "resource-conflict")
				if f.witness("") != before {
					t.Fatal("unknown mode refusal changed publication, custody, ownership or audit")
				}
			}
		})
	}
}

func TestBrewfilePublicationModeRollsBackAfterSignedPublication(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	f.endpoint()
	group := f.consoleGroup("Pinned mode")
	groupKey := "imported-staticgroup-" + group
	fleet := removalSpec("Authoritative fleet", "git")
	fleet["authoritative"] = true
	pinned := removalSpec("Pinned", "git")
	pinned["target"] = map[string]any{"kind": "StaticGroup", "key": groupKey, "revision": 1, "priority": 10}
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "fleet", fleet}, applyResource{"Brewfile", "pinned", pinned})
	response := f.post("apply", f.apply.Secret, "mode-rollback-initial", applyBody(bundle, f.planOf(bundle)), nil)
	if response.Code != http.StatusOK {
		t.Fatalf("initial=%d %s", response.Code, response.Body.String())
	}
	f.requireSignedRevisions(2, 1)
	// The fleet publication and its mode update complete before deleting the
	// still-referenced group fails. The previous accepted mode must survive.
	bundle = f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{groupKey, "fleet"}}, applyResource{"StaticGroup", groupKey, nil}, applyResource{"Brewfile", "fleet", removalSpec("Additive fleet", "git")})
	body := applyBody(bundle, f.planOf(bundle))
	before := f.witness("")
	response = f.post("apply", f.apply.Secret, "mode-rollback-late-fail", body, nil)
	requireApplyError(t, response, http.StatusConflict, "resource-in-use")
	if f.witness("") != before {
		t.Fatal("late failure changed accepted publication mode or signed policy")
	}
	var authoritative bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT authoritative FROM brewfile_policy_contributions WHERE brewfile_id=(SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key='fleet')`).Scan(&authoritative); err != nil || !authoritative {
		t.Fatalf("rolled-back mode=%v err=%v", authoritative, err)
	}
	f.requireSignedRevisions(2, 1)
}
