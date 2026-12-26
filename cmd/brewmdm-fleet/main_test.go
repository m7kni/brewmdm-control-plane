package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestPlanRefusesExistingArtefactBeforeReadingTree(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(plan, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	err := run(context.Background(), []string{"plan", "--tree", filepath.Join(dir, "missing"), "--plan-file", plan}, &bytes.Buffer{})
	if err == nil || err.Error() != "plan artifact must be a new file" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAdoptAppliesOnlyToAPlanFromGit(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	err := run(context.Background(), []string{"plan", "--tree", dir, "--adopt", "macs", "--plan-file", plan}, &bytes.Buffer{})
	if err == nil || err.Error() != "--adopt requires --git" {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := os.Lstat(plan); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused plan left an artifact")
	}
}

func TestPlanFromGitRefusesALocalTree(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	err := run(context.Background(), []string{"plan", "--git", "--tree", dir, "--plan-file", plan}, &bytes.Buffer{})
	if err == nil || err.Error() != "choose --tree or --git, not both" {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := os.Lstat(plan); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused plan left an artifact")
	}
}

type noBrowser struct{}

func (noBrowser) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{}, errors.New("browser session refused")
}

// This proof drives the command entry point through TLS, production routes,
// scoped tokens, real PostgreSQL, planner and transactional apply. Git commits
// the exported bytes locally; no remote, live credential or deployed server is used.
func TestFleetCLITransactionalRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	// Startup sets this origin before policy publication; use the same fixture
	// authority here rather than leaving the fresh schema unconfigured.
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://console.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	pool := h.ApplicationPool()
	userID, sessionID, identityID := uuid.New(), uuid.New(), uuid.New()
	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, e := pool.Exec(ctx, query, args...); e != nil {
			t.Fatal(e)
		}
	}
	mustExec(`INSERT INTO users(id,state) VALUES($1,'active')`, userID)
	mustExec(`INSERT INTO access_assignments(user_id,role,role_source,limited) VALUES($1,'owner','local',false)`, userID)
	testdb.SeedStartupBoundIdentity(ctx, t, pool, identityID, userID)
	td, cd := sha256.Sum256([]byte("CLI fixture session")), sha256.Sum256([]byte("CLI fixture CSRF"))
	mustExec(`INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sessionID, userID, identityID, td[:], cd[:])
	session := auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	display, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits := fleetconfig.Limits{MaximumTargets: int(protocol.OperationCommandOperationTargets)}
	groupService := groups.NewService(pool, groups.Limits{PageItems: display.PageItems, CursorUTF8Bytes: display.CursorUTF8Bytes, ResponseBytes: display.ResponseBytes, NameUTF8Bytes: display.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: display.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: protocol.OperationCommandOperationTargets})
	id, fp := sha256.Sum256([]byte("CLI seed operation")), sha256.Sum256([]byte("CLI seed request"))
	seeded, err := groupService.Create(ctx, groups.CreateInput{UserID: session.UserID, SessionID: session.ID, Name: "Seeded group", EndpointIDs: []string{}, IdempotencyDigest: id[:], RequestFingerprint: fp[:]})
	if err != nil {
		t.Fatal(err)
	}
	read, err := fleetconfig.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("CLI fixture policy wrapping key"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, key[:])
	if err != nil {
		t.Fatal(err)
	}
	appender := audit.NewPostgresAppender()
	apply, err := fleetconfig.NewApplyService(pool, limits, tokens, groupService, brewfile.NewService(pool, nil), policy.NewService(pool, keys, appender), appender)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err = httpapi.MountFleetConfigRoutes(router, httpapi.FleetConfigRoutesConfig{Tokens: tokens, Service: read, Sessions: noBrowser{}, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	if err = httpapi.MountFleetConfigApplyRoutes(router, httpapi.FleetConfigApplyRoutesConfig{Service: apply}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(router)
	defer server.Close()
	// Only this sequential test changes the process-edge HTTP transport. The
	// command still constructs its production client and redirect policy.
	previous := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = previous }()
	dir := t.TempDir()
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	tokenPaths := map[string]string{}
	tokenIDs := map[string]string{}
	for _, scope := range []apitoken.Scope{apitoken.FleetConfigExport, apitoken.FleetConfigPlan, apitoken.FleetConfigApply} {
		minted, e := tokens.Mint(ctx, session, apitoken.MintInput{Name: "CLI " + string(scope), Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().Add(time.Hour)})
		if e != nil {
			t.Fatal(e)
		}
		name := filepath.Join(dir, strings.ReplaceAll(string(scope), ":", "-")+".token")
		if err = os.WriteFile(name, []byte(minted.Secret), 0600); err != nil {
			t.Fatal(err)
		}
		tokenPaths[string(scope)] = name
		tokenIDs[string(scope)] = minted.Token.ID
	}
	invoke := func(command, scope string, args ...string) string {
		t.Helper()
		var output bytes.Buffer
		all := []string{command, "--server", server.URL, "--token-file", tokenPaths[scope]}
		all = append(all, args...)
		if e := run(ctx, all, &output); e != nil {
			t.Fatalf("%s: %v", command, e)
		}
		return output.String()
	}
	tree := filepath.Join(dir, "tree")
	revision := "0123456789abcdef0123456789abcdef01234567"
	invoke("export", "fleet-config:export", "--tree", tree, "--source-revision", revision)
	first, _, err := fleetclient.ReadTree(tree)
	if err != nil {
		t.Fatal(err)
	}
	another := filepath.Join(dir, "another")
	invoke("export", "fleet-config:export", "--tree", another, "--source-revision", revision)
	second, _, err := fleetclient.ReadTree(another)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(first)
	b, _ := json.Marshal(second)
	if !bytes.Equal(a, b) {
		t.Fatal("unchanged export bytes differ")
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- only literal fixture commands reach this local helper.
		cmd.Dir = tree
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
		if output, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("fixture git failed: %v %s", e, output)
		}
	}
	git("init", "--quiet")
	git("add", "--", "fleet.json", "resources")
	git("-c", "user.name=CLI Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "Export fixture")
	artifact := filepath.Join(dir, "noop.json")
	invoke("plan", "fleet-config:plan", "--tree", tree, "--plan-file", artifact, "--json")
	var noop fleetclient.ReviewedPlan
	if err = readJSON(artifact, &noop); err != nil {
		t.Fatal(err)
	}
	if len(noop.Plan.Entries) != 1 || noop.Plan.Entries[0].Action != "noop" {
		t.Fatalf("export did not plan noop: %+v", noop.Plan.Entries)
	}
	// A plan file holds the bundle and each resource before and after, so the
	// largest takes about 33 MB. Trailing space stands in for the content.
	saved, err := os.ReadFile(artifact) // #nosec G304 -- the fixture's own temporary file.
	if err != nil {
		t.Fatal(err)
	}
	largest := filepath.Join(dir, "largest.json")
	if err = os.WriteFile(largest, append(saved, bytes.Repeat([]byte(" "), 33<<20)...), 0600); err != nil { // #nosec G703 -- the fixture's own temporary file.
		t.Fatal(err)
	}
	if err = run(ctx, []string{"diff", "--plan-file", largest}, &bytes.Buffer{}); err != nil {
		t.Errorf("a plan file as large as the largest plan: %v", err)
	}
	// Change one representable field and update the exact-byte manifest hash.
	raw, err := base64.StdEncoding.DecodeString(first.Files[0].ContentBase64)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("Seeded group"), []byte("Reviewed group"))
	if err = os.WriteFile(filepath.Join(tree, first.Files[0].Path), raw, 0600); err != nil {
		t.Fatal(err)
	}
	var fleet fleetconfig.Fleet
	rootRaw, _ := base64.StdEncoding.DecodeString(first.Root.ContentBase64)
	if err = json.Unmarshal(rootRaw, &fleet); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	fleet.Resources[0].SHA256 = hex.EncodeToString(sum[:])
	rootRaw, _ = json.Marshal(fleet)
	if err = os.WriteFile(filepath.Join(tree, "fleet.json"), rootRaw, 0600); err != nil {
		t.Fatal(err)
	}
	artifact = filepath.Join(dir, "reviewed.json")
	invoke("plan", "fleet-config:plan", "--tree", tree, "--plan-file", artifact, "--json")
	var reviewed fleetclient.ReviewedPlan
	if err = readJSON(artifact, &reviewed); err != nil {
		t.Fatal(err)
	}
	if reviewed.Plan.Entries[0].Action != "update" {
		t.Fatal("reviewed change missing")
	}
	var human bytes.Buffer
	if err = run(ctx, []string{"diff", "--plan-file", artifact}, &human); err != nil || !strings.Contains(human.String(), "Reviewed group") {
		t.Fatalf("CLI human diff missing reviewed state: %v", err)
	}
	tampered := reviewed
	tampered.Plan.Entries = append([]fleetconfig.PlanEntry(nil), reviewed.Plan.Entries...)
	tampered.Plan.Entries[0].Action = "noop"
	badRaw, _ := json.Marshal(tampered)
	badArtifact := filepath.Join(dir, "tampered.json")
	if err = os.WriteFile(badArtifact, badRaw, 0600); err != nil {
		t.Fatal(err)
	}
	human.Reset()
	if err = run(ctx, []string{"diff", "--plan-file", badArtifact}, &human); err == nil || human.Len() != 0 {
		t.Fatal("CLI rendered tampered review artifact")
	}
	keyFile := filepath.Join(dir, "key")
	if err = os.WriteFile(keyFile, []byte("CLI-fixture-idempotency-key"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--plan-file", artifact, "--plan-digest", reviewed.Plan.PlanDigest, "--idempotency-key-file", keyFile}
	receipt := invoke("apply", "fleet-config:apply", args...)
	replay := invoke("apply", "fleet-config:apply", args...)
	if receipt != replay {
		t.Fatal("idempotent CLI replay changed receipt")
	}
	var result fleetconfig.ApplyReceipt
	if err = json.Unmarshal([]byte(receipt), &result); err != nil {
		t.Fatal(err)
	}
	if result.TokenID != tokenIDs["fleet-config:apply"] || result.TokenScope != "fleet-config:apply" || result.SourceRevision != revision {
		t.Fatal("receipt attribution wrong")
	}
	var name string
	var revisionNumber, audits, receipts int
	if err = pool.QueryRow(ctx, `SELECT name,current_revision FROM device_groups WHERE id=$1`, seeded.Group.ID).Scan(&name, &revisionNumber); err != nil || name != "Reviewed group" || revisionNumber != 2 {
		t.Fatalf("domain readback %q revision=%d err=%v", name, revisionNumber, err)
	}
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_events a JOIN fleet_config_apply_receipts r ON a.data->>'receiptId'=r.id::text WHERE a.event_type='fleet-config.resource.applied' AND a.data->>'tokenId'=$1 AND a.data->>'tokenScope'='fleet-config:apply' AND r.source_revision=$2`, result.TokenID, revision).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit attribution %d %v", audits, err)
	}
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM fleet_config_apply_receipts`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("replay wrote receipt %d %v", receipts, err)
	}
	// This transport fixture proves the closed ownership-error vocabulary only.
	// Fleet apply uses stale-plan for ownership movement; the production proof
	// below exercises that refusal rather than claiming this fixture is a route.
	conflictServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(409)
		_, _ = w.Write([]byte(`{"error":"code-owned","resourceKey":"engineering","sourceRevision":"0123456789abcdef0123456789abcdef01234567"}`))
	}))
	defer conflictServer.Close()
	var machine bytes.Buffer
	conflictArgs := []string{"apply", "--server", conflictServer.URL, "--token-file", tokenPaths["fleet-config:apply"], "--plan-file", artifact, "--plan-digest", reviewed.Plan.PlanDigest, "--idempotency-key-file", keyFile, "--json"}
	err = run(ctx, conflictArgs, &machine)
	if err == nil || !strings.Contains(err.Error(), `resource-key="engineering"`) || !strings.Contains(err.Error(), revision) {
		t.Fatalf("CLI human ownership conflict: %v", err)
	}
	var conflict map[string]any
	if e := json.Unmarshal(machine.Bytes(), &conflict); e != nil || conflict["error"] != "code-owned" || conflict["resourceKey"] != "engineering" || conflict["sourceRevision"] != revision {
		t.Fatalf("CLI JSON ownership conflict: %s %v", machine.String(), e)
	}
	// Scope failures cross the same CLI boundary and never leak bearer material.
	var output bytes.Buffer
	err = run(ctx, []string{"apply", "--server", server.URL, "--token-file", tokenPaths["fleet-config:plan"], "--plan-file", artifact, "--plan-digest", reviewed.Plan.PlanDigest, "--idempotency-key-file", keyFile}, &output)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("scope refusal: %v", err)
	}
	// Ownership-only movement invalidates the digest without changing group
	// content. The actual server must refuse it without a new apply receipt.
	staleArtifact := filepath.Join(dir, "ownership-stale.json")
	invoke("plan", "fleet-config:plan", "--tree", tree, "--plan-file", staleArtifact, "--json")
	var stale fleetclient.ReviewedPlan
	if err = readJSON(staleArtifact, &stale); err != nil {
		t.Fatal(err)
	}
	if _, err = codeownership.NewService(pool).Suspend(ctx, codeownership.SuspendInput{UserID: session.UserID, SessionID: session.ID, Class: "group", ResourceID: seeded.Group.ID, Reason: "CLI fixture repair"}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyFile, []byte("CLI-fixture-stale-key"), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	err = run(ctx, []string{"apply", "--server", server.URL, "--token-file", tokenPaths["fleet-config:apply"], "--plan-file", staleArtifact, "--plan-digest", stale.Plan.PlanDigest, "--idempotency-key-file", keyFile, "--json"}, &output)
	var refused struct {
		Status int    `json:"status"`
		Error  string `json:"error"`
	}
	if err == nil || !strings.Contains(err.Error(), "stale-plan") || json.Unmarshal(output.Bytes(), &refused) != nil || refused.Status != 409 || refused.Error != "stale-plan" {
		t.Fatalf("production ownership conflict: err=%v output=%s", err, output.String())
	}
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM fleet_config_apply_receipts`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("stale ownership wrote receipt %d %v", receipts, err)
	}

	// Drive the same production CLI through a published Brewfile followed by
	// an explicitly present empty declaration list. Omitted group ownership is
	// retained, and the final package must disappear from the compiled policy.
	brewTree := filepath.Join(dir, "brew-tree")
	if err = os.MkdirAll(filepath.Join(brewTree, "resources", "brewfiles"), 0700); err != nil {
		t.Fatal(err)
	}
	brewPath := "resources/brewfiles/tools--tools.json"
	writeBrew := func(spec string) {
		t.Helper()
		doc := fleetconfig.Resource{APIVersion: fleetconfig.APIVersion, Kind: "Brewfile", Key: "tools", DesiredState: "present", Spec: json.RawMessage(spec)}
		raw, e := json.Marshal(doc)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(brewTree, brewPath), raw, 0600); e != nil {
			t.Fatal(e)
		}
		digest := sha256.Sum256(raw)
		root := fleet
		root.Resources = []fleetconfig.ResourceRef{{Path: brewPath, SHA256: hex.EncodeToString(digest[:])}}
		raw, e = json.Marshal(root)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(brewTree, "fleet.json"), raw, 0600); e != nil {
			t.Fatal(e)
		}
		var validation bytes.Buffer
		if e = run(ctx, []string{"validate", "--tree", brewTree}, &validation); e != nil {
			t.Fatal(e)
		}
	}
	writeBrew(`{"name":"Tools","entries":[{"kind":"brew","value":"wget"}],"authoritative":false}`)
	applyBrew := func(stem string) fleetclient.ReviewedPlan {
		t.Helper()
		artifact := filepath.Join(dir, stem+".json")
		invoke("plan", "fleet-config:plan", "--tree", brewTree, "--plan-file", artifact, "--json")
		var reviewed fleetclient.ReviewedPlan
		if e := readJSON(artifact, &reviewed); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(keyFile, []byte("CLI-fixture-"+stem+"-key"), 0600); e != nil {
			t.Fatal(e)
		}
		invoke("apply", "fleet-config:apply", "--plan-file", artifact, "--plan-digest", reviewed.Plan.PlanDigest, "--idempotency-key-file", keyFile)
		return reviewed
	}
	applyBrew("brew-create")
	var publishedRaw []byte
	if err = pool.QueryRow(ctx, `SELECT canonical_payload FROM policy_baselines ORDER BY revision DESC LIMIT 1`).Scan(&publishedRaw); err != nil {
		t.Fatal(err)
	}
	var publishedPayload protocol.EffectivePolicyPayloadV2
	if err = json.Unmarshal(publishedRaw, &publishedPayload); err != nil || len(publishedPayload.Formulae.Required) != 1 || publishedPayload.Formulae.Required[0] != "homebrew/core/wget" {
		t.Fatalf("initial Brewfile declaration was not published: %s %v", publishedRaw, err)
	}
	writeBrew(`{"name":"Tools","entries":[],"authoritative":false}`)
	emptyArtifact := filepath.Join(dir, "brew-empty.json")
	invoke("plan", "fleet-config:plan", "--tree", brewTree, "--plan-file", emptyArtifact, "--json")
	var empty fleetclient.ReviewedPlan
	if err = readJSON(emptyArtifact, &empty); err != nil {
		t.Fatal(err)
	}
	human.Reset()
	if err = run(ctx, []string{"diff", "--plan-file", emptyArtifact}, &human); err != nil || !strings.Contains(human.String(), `remove "brew" "homebrew/core/wget"`) {
		t.Fatalf("production removal summary missing: %v %s", err, human.String())
	}
	// Removing the derived summary must fail before any diff is rendered.
	for i := range empty.Plan.Entries {
		empty.Plan.Entries[i].RemovedEntries = nil
	}
	badRaw, _ = json.Marshal(empty)
	if err = os.WriteFile(badArtifact, badRaw, 0600); err != nil {
		t.Fatal(err)
	}
	human.Reset()
	if err = run(ctx, []string{"diff", "--plan-file", badArtifact}, &human); err == nil || human.Len() != 0 {
		t.Fatal("CLI rendered tampered production removal summary")
	}
	applyBrew("brew-empty-apply")
	var policyRaw []byte
	if err = pool.QueryRow(ctx, `SELECT canonical_payload FROM policy_baselines ORDER BY revision DESC LIMIT 1`).Scan(&policyRaw); err != nil {
		t.Fatal(err)
	}
	var policyPayload protocol.EffectivePolicyPayloadV2
	if err = json.Unmarshal(policyRaw, &policyPayload); err != nil || len(policyPayload.Formulae.Required) != 0 {
		t.Fatalf("final Brewfile declaration survives: %s %v", policyRaw, err)
	}
	var ownershipState string
	if err = pool.QueryRow(ctx, `SELECT o.state FROM fleet_config_resource_ownership o JOIN fleet_config_resource_keys k USING(resource_key) WHERE k.resource_id=$1`, seeded.Group.ID).Scan(&ownershipState); err != nil || ownershipState != "suspended" {
		t.Fatalf("omission altered ownership: %q %v", ownershipState, err)
	}
	emptyExport := filepath.Join(dir, "empty-export")
	invoke("export", "fleet-config:export", "--tree", emptyExport, "--source-revision", revision)
	emptyReplan := filepath.Join(dir, "empty-replan.json")
	invoke("plan", "fleet-config:plan", "--tree", emptyExport, "--plan-file", emptyReplan, "--json")
	var final fleetclient.ReviewedPlan
	if err = readJSON(emptyReplan, &final); err != nil {
		t.Fatal(err)
	}
	for _, entry := range final.Plan.Entries {
		if entry.Action != "noop" {
			t.Fatalf("empty export did not converge: %+v", entry)
		}
	}

	t.Run("MDM backup", func(t *testing.T) {
		mustExec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('mdm.appleBusiness.binding','"fixture-service@fixture-version"',1,$1,$2,now())`, userID, sessionID)
		mustExec(`INSERT INTO mdm_ade_sync_state(server_id,credential_version,cursor_value,cursor_observed_at) VALUES('fixture-service','not-exported-credential-version','not-exported-provider-cursor',now())`)
		const definition = `{"profile_name":"Office Macs","url":"https://device.example.test/mdm/v1/ade/enroll","is_mandatory":true,"is_supervised":true,"is_mdm_removable":false,"await_device_configured":true,"skip_setup_items":["LiquidGlass"]}`
		insertADE := func(id string) {
			mustExec(`INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition,defined_credential_version) VALUES('fixture-service',$1,'macos',27,0,$2,'not-exported-credential-version')`, id, definition)
		}
		const opaqueID = "Opaque +/Identifier"
		longID := strings.Repeat("A", 255) // Existing ADE identifier byte bound.
		insertADE("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
		insertADE(opaqueID)
		insertADE(strings.ToLower(opaqueID))
		insertADE(longID)
		const editorNameLimit = 1024 // Existing serving PPPC and FileVault byte bound.
		fileVaultName := strings.Repeat("FileVault ", 14) + "exclusion"
		pppcName := strings.Repeat("Privacy-", editorNameLimit/len("Privacy-"))
		mustExec(`INSERT INTO mdm_devices(device_channel_id) VALUES('fixture-backup-channel')`)
		enrolment, assignment, editor, editorRevision := uuid.New(), uuid.New(), uuid.New(), uuid.New()
		mustExec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,'fixture-backup-channel','fixture-backup-channel','device')`, enrolment)
		mustExec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'test.example.filevault',false,'imperative','imperative_below_product_floor',$3,1,'absent')`, assignment, enrolment, make([]byte, 32))
		mustExec(`INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,'test.example.filevault',$4,$5,'filevault')`, editor, enrolment, assignment, uuid.New(), uuid.New())
		mustExec(`INSERT INTO mdm_profile_document_revisions(id,document_id,canonical_payload,editor_kind,filevault_display_name) VALUES($1,$2,'{"mode":"exclude","location":"Help desk"}','filevault',$3)`, editorRevision, editor, fileVaultName)
		mustExec(`UPDATE mdm_profile_documents SET current_revision_id=$1 WHERE id=$2`, editorRevision, editor)
		mustExec(`INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',$2,$3,1,1,$4,$5,$6)`, uuid.New(), []byte("not-exported-certificate"), make([]byte, 32), make([]byte, 12), []byte("not-exported-private-key"), make([]byte, 16))
		pppcProfile, pppcAssignment, pppcDoc, pppcRev := uuid.New(), uuid.New(), uuid.New(), uuid.New()
		mustExec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,'test.example.pppc',$2,$3,$4,$5,ARRAY['com.apple.TCC.configuration-profile-policy'],'editor_pppc')`, pppcProfile, uuid.New(), pppcName, []byte("not-exported-generated-profile"), make([]byte, 32))
		mustExec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,'test.example.pppc',$3,true,'imperative','imperative_below_product_floor',$4,1,'imperative_install_pending')`, pppcAssignment, enrolment, pppcProfile, make([]byte, 32))
		mustExec(`INSERT INTO mdm_profile_documents(id,enrolment_id,assignment_id,profile_identifier,profile_uuid,payload_uuid) VALUES($1,$2,$3,'test.example.pppc',$4,$5)`, pppcDoc, enrolment, pppcAssignment, uuid.New(), uuid.New())
		mustExec(`INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload) VALUES($1,$2,$3,'{"Services":{"AddressBook":[{"Identifier":"test.example.client","IdentifierType":"bundleID","CodeRequirement":"identifier test.example.client","Authorization":"Allow","Comment":"Contact access for the fixture client"}]}}')`, pppcRev, pppcDoc, pppcProfile)
		mustExec(`UPDATE mdm_profile_documents SET current_revision_id=$1 WHERE id=$2`, pppcRev, pppcDoc)
		mustExec(`INSERT INTO mdm_layer_group_priorities(group_id,priority,priority_revision,assigned_by_user_id,assigned_at) VALUES($1,17,1,$2,now())`, seeded.Group.ID, userID)
		exportArgs := func(path string) []string {
			return []string{"export", "--server", server.URL, "--token-file", tokenPaths["fleet-config:export"], "--tree", path, "--source-revision", revision}
		}
		readBackup := func(t *testing.T, path string, scope fleetconfig.Scope) fleetconfig.ValidatedBundle {
			t.Helper()
			args := exportArgs(path)
			if scope.Mode != "complete" {
				scopePath := filepath.Join(t.TempDir(), "scope.json")
				raw, err := json.Marshal(scope)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(scopePath, raw, 0600); err != nil {
					t.Fatal(err)
				}
				args = append(args, "--scope-file", scopePath)
			}
			if err := run(ctx, args, &bytes.Buffer{}); err != nil {
				t.Fatalf("export saved MDM configuration: %v", err)
			}
			_, bundle, err := fleetclient.ReadTree(path)
			if err != nil {
				t.Fatal(err)
			}
			return bundle
		}
		t.Run("opaque ADE identifiers", func(t *testing.T) {
			bundle := readBackup(t, filepath.Join(t.TempDir(), "ade"), fleetconfig.Scope{Mode: "partial", Kinds: []string{"ADEProfile"}})
			keys := map[string]string{}
			for _, doc := range bundle.Documents {
				var spec struct {
					ID string `json:"profileUuid"`
				}
				if err := json.Unmarshal(doc.Resource.Spec, &spec); err != nil {
					t.Fatal(err)
				}
				keys[spec.ID] = doc.Resource.Key
			}
			key, lowerKey := keys[opaqueID], keys[strings.ToLower(opaqueID)]
			if key == "" || lowerKey == "" || key == lowerKey || keys[longID] == "" {
				t.Fatal("ADE export lost a supported identifier or merged case-distinct identifiers")
			}
			selected := readBackup(t, filepath.Join(t.TempDir(), "one"), fleetconfig.Scope{Mode: "partial", Keys: []string{key}})
			if len(selected.Documents) != 1 || selected.Documents[0].Resource.Key != key {
				t.Fatal("ADE key-scoped export did not select the exact identifier")
			}
		})
		t.Run("long editor display names", func(t *testing.T) {
			bundle := readBackup(t, filepath.Join(t.TempDir(), "editors"), fleetconfig.Scope{Mode: "partial", Kinds: []string{"MDMEditorProfile"}})
			names := map[string]string{}
			for _, doc := range bundle.Documents {
				var spec struct {
					Name       string `json:"name"`
					Identifier string `json:"profileIdentifier"`
				}
				if err := json.Unmarshal(doc.Resource.Spec, &spec); err != nil {
					t.Fatal(err)
				}
				names[spec.Identifier] = spec.Name
			}
			if names["test.example.pppc"] != pppcName || names["test.example.filevault"] != fileVaultName {
				t.Fatal("editor export did not preserve both saved names")
			}
		})
		backup := filepath.Join(dir, "mdm-backup")
		bundle := readBackup(t, backup, fleetconfig.Scope{Mode: "complete"})
		var out bytes.Buffer
		seen := map[string]string{}
		for _, document := range bundle.Documents {
			seen[document.Resource.Kind] += string(document.Resource.Spec)
			for _, excluded := range []string{"not-exported-credential-version", "not-exported-provider-cursor", "device.example.test", "not-exported-certificate", "not-exported-private-key", "not-exported-generated-profile"} {
				if bytes.Contains(document.Canonical, []byte(excluded)) {
					t.Fatal("MDM export included excluded source state")
				}
			}
		}
		if !strings.Contains(seen["ADEProfile"], `"skipSetupItems":["LiquidGlass"]`) || !strings.Contains(seen["AppleBusinessBinding"], `"credentialVersion":"fixture-version"`) {
			t.Fatal("fleet CLI export omitted the ADE definition or Apple Business binding reference")
		}
		if !strings.Contains(seen["MDMEditorProfile"], `"fileVault":{"mode":"exclude","location":"Help desk"}`) || !strings.Contains(seen["MDMEditorProfile"], `"CodeRequirement":"identifier test.example.client"`) || !strings.Contains(seen["MDMEditorProfile"], enrolment.String()) || !strings.Contains(seen["MDMLayerPriority"], `"priority":17`) {
			t.Fatal("fleet CLI export omitted the editor policies, their target or the layer priority")
		}
		const comment = `"Comment":"Contact access for the fixture client"`
		if !strings.Contains(seen["MDMEditorProfile"], comment) {
			t.Fatal("fleet CLI export omitted the saved PPPC Comment")
		}
		mdmArtifact := filepath.Join(dir, "mdm-noop.json")
		invoke("plan", "fleet-config:plan", "--tree", backup, "--plan-file", mdmArtifact, "--json")
		var mdmPlan fleetclient.ReviewedPlan
		if err = readJSON(mdmArtifact, &mdmPlan); err != nil {
			t.Fatal(err)
		}
		if len(mdmPlan.Plan.Entries) != len(bundle.Documents) {
			t.Fatal("MDM plan omitted exported resources")
		}
		var plannedComment bool
		for _, entry := range mdmPlan.Plan.Entries {
			if entry.Action != "noop" || !bytes.Equal(entry.Before, entry.After) {
				t.Fatal("unchanged MDM export did not round-trip through plan")
			}
			if entry.Kind == "MDMEditorProfile" && bytes.Contains(entry.After, []byte(comment)) {
				plannedComment = true
			}
		}
		if !plannedComment {
			t.Fatal("fleet CLI plan omitted the exported PPPC Comment")
		}
		applyArgs := []string{"apply", "--server", server.URL, "--token-file", tokenPaths["fleet-config:apply"], "--plan-file", mdmArtifact, "--plan-digest", mdmPlan.Plan.PlanDigest, "--idempotency-key-file", keyFile}
		out.Reset()
		if err = run(ctx, applyArgs, &out); err == nil || !strings.Contains(err.Error(), "unrepresentable-resource") {
			t.Fatal("fleet CLI did not refuse applying a read-only backup")
		}
		t.Run("saved long PPPC requirement", func(t *testing.T) {
			bounds, err := adminapi.FleetConfigLimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			longTarget := uuid.New()
			const channel = "fixture-pppc-length-channel"
			mustExec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family) VALUES($1,'macOS','14.0','macos','Mac')`, channel)
			mustExec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','com.apple.mgmt.test','fixture-magic','aa',true,1)`, longTarget, channel)
			mustExec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, longTarget)
			validator, err := profiles.NewValidator(int(bounds.ResourceBytes)) // #nosec G115 -- limits authority checks the native integer range.
			if err != nil {
				t.Fatal(err)
			}
			editorService, err := profiles.NewService(profiles.NewPostgresStore(pool, appender), validator)
			if err != nil {
				t.Fatal(err)
			}
			const identifier = "test.example.pppc-length"
			const prefix = "identifier \"" + identifier + "\" and\n anchor apple generic and info[Fixture] = \"Cafe\u0301"
			const suffix = `"`
			length, err := adminapi.PPPCCodeRequirementUTF8BytesV1()
			if err != nil || uint64(length) <= bounds.GeneralStringUTF8Bytes { // #nosec G115 -- the authority accepts only positive lengths.
				t.Fatalf("PPPC fixture requires a distinct, larger byte limit: %v", err)
			}
			requirement := func(size int) string {
				return prefix + strings.Repeat("x", size-len(prefix+suffix)) + suffix
			}
			save := func(value, idempotencyKey string) (profiles.PPPCEditorSaveResponse, error) {
				payload, err := json.Marshal(map[string]any{"Services": map[string]any{"AddressBook": []map[string]string{{
					"Identifier": identifier, "IdentifierType": "bundleID", "CodeRequirement": value, "Authorization": "Deny",
				}}}})
				if err != nil {
					t.Fatal(err)
				}
				return editorService.SavePPPCEditor(ctx, session, profiles.PPPCEditorSaveRequest{
					EnrolmentID: longTarget.String(), DisplayName: "Synthetic long requirement", ProfileIdentifier: identifier, Payload: payload,
				}, idempotencyKey)
			}
			if _, err := save(requirement(length+1), "fixture-oversized-pppc-requirement"); !errors.Is(err, profiles.ErrInvalidProfile) {
				t.Fatalf("editor must refuse a requirement one UTF-8 byte over its bound: %v", err)
			}
			want := requirement(length)
			saved, err := save(want, "fixture-long-pppc-requirement")
			if err != nil {
				t.Fatalf("save valid PPPC editor input: %v", err)
			}
			type requirements struct {
				CodeRequirement           string
				AEReceiverCodeRequirement string
			}
			assertRoundTrip := func(t *testing.T, documentID, service string, want requirements) {
				t.Helper()
				key := "imported-mdmeditorprofile-" + documentID
				tree := filepath.Join(t.TempDir(), "pppc")
				bundle := readBackup(t, tree, fleetconfig.Scope{Mode: "partial", Keys: []string{key}})
				if len(bundle.Documents) != 1 || bundle.Documents[0].Resource.Key != key {
					t.Fatal("selected export must contain the saved PPPC document")
				}
				assertRequirements := func(raw []byte) {
					t.Helper()
					var resource struct {
						Spec struct {
							PPPC []struct {
								Name    string
								Entries []requirements
							}
						}
					}
					if err := json.Unmarshal(raw, &resource); err != nil || len(resource.Spec.PPPC) != 1 || resource.Spec.PPPC[0].Name != service || len(resource.Spec.PPPC[0].Entries) != 1 || resource.Spec.PPPC[0].Entries[0] != want {
						t.Fatal("the saved requirements did not round-trip byte for byte")
					}
				}
				assertRequirements(bundle.Documents[0].Canonical)
				artifact := filepath.Join(t.TempDir(), "pppc-plan.json")
				args := []string{"plan", "--server", server.URL, "--token-file", tokenPaths["fleet-config:plan"], "--tree", tree, "--plan-file", artifact, "--json"}
				if err := run(ctx, args, &bytes.Buffer{}); err != nil {
					t.Fatalf("plan saved PPPC configuration: %v", err)
				}
				var reviewed fleetclient.ReviewedPlan
				if err := readJSON(artifact, &reviewed); err != nil {
					t.Fatal(err)
				}
				if len(reviewed.Plan.Entries) != 1 || reviewed.Plan.Entries[0].Key != key || reviewed.Plan.Entries[0].Action != "noop" {
					t.Fatal("selected PPPC export must plan one no-op")
				}
				assertRequirements(reviewed.Plan.Entries[0].Before)
				assertRequirements(reviewed.Plan.Entries[0].After)
				var report bytes.Buffer
				if err := run(ctx, []string{"diff", "--plan-file", artifact, "--json"}, &report); err != nil {
					t.Fatalf("re-open the saved PPPC plan: %v", err)
				}
				var reported fleetconfig.Plan
				if err := json.Unmarshal(report.Bytes(), &reported); err != nil || len(reported.Entries) != 1 {
					t.Fatal("the saved PPPC plan must produce a report for the selected document")
				}
				assertRequirements(reported.Entries[0].Before)
				assertRequirements(reported.Entries[0].After)
			}
			assertRoundTrip(t, saved.Document.ID, "AddressBook", requirements{CodeRequirement: want})
			t.Run("AppleEvents receiver requirement", func(t *testing.T) {
				const receiver = "test.example.receiver"
				const receiverPrefix = "identifier \"" + receiver + "\" and\r\n\tanchor apple generic and info[Fixture] = \"Cafe\u0301"
				receiverRequirement := receiverPrefix + strings.Repeat("x", length-len(receiverPrefix+suffix)) + suffix
				payload, err := json.Marshal(map[string]any{"Services": map[string]any{"AppleEvents": []map[string]string{{
					"Identifier": identifier, "IdentifierType": "bundleID", "CodeRequirement": want, "Authorization": "Deny",
					"AEReceiverIdentifier": receiver, "AEReceiverIdentifierType": "bundleID", "AEReceiverCodeRequirement": receiverRequirement,
				}}}})
				if err != nil {
					t.Fatal(err)
				}
				saved, err := editorService.SavePPPCEditor(ctx, session, profiles.PPPCEditorSaveRequest{
					EnrolmentID: longTarget.String(), DisplayName: "Synthetic AppleEvents requirements", ProfileIdentifier: "test.example.pppc-events", Payload: payload,
				}, "fixture-apple-events-requirements")
				if err != nil {
					t.Fatalf("save legal multiline AppleEvents editor input: %v", err)
				}
				stored, err := editorService.GetPPPCEditor(ctx, session, saved.Document.ID)
				if err != nil {
					t.Fatalf("read saved AppleEvents input: %v", err)
				}
				var readback struct{ Services map[string][]requirements }
				wantBoth := requirements{CodeRequirement: want, AEReceiverCodeRequirement: receiverRequirement}
				if err := json.Unmarshal(stored.Payload, &readback); err != nil || len(readback.Services["AppleEvents"]) != 1 || readback.Services["AppleEvents"][0] != wantBoth {
					t.Fatal("the editor did not store both requirements byte for byte")
				}
				t.Log("saved and read back both AppleEvents requirements byte for byte")
				assertRoundTrip(t, stored.ID, "AppleEvents", wantBoth)
			})
		})
		assertRefused := func(t *testing.T, excluded string) {
			t.Helper()
			refused := filepath.Join(t.TempDir(), "refused")
			var out bytes.Buffer
			err := run(ctx, exportArgs(refused), &out)
			if err == nil || !strings.Contains(err.Error(), "unrepresentable-resource") || strings.Contains(err.Error(), excluded) || strings.Contains(out.String(), excluded) {
				t.Fatal("invalid saved value did not fail closed")
			}
			if _, err := os.Lstat(refused); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("refused export left a tree")
			}
		}
		t.Run("invalid editor name", func(t *testing.T) {
			// Simulate a stored row that bypassed the editor's 1024-byte check.
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profiles SET display_name=$1 WHERE id=$2`, pppcName+"!", pppcProfile); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profiles SET display_name=$1 WHERE id=$2`, pppcName, pppcProfile); err != nil {
					t.Error(err)
				}
			})
			assertRefused(t, pppcName)
		})
		t.Run("non-ASCII ADE identifier", func(t *testing.T) {
			// PostgreSQL can store a value that the ADE definition client refuses.
			const badID = "not-exported-opaque-α"
			insertADE(badID)
			t.Cleanup(func() {
				if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_ade_profiles WHERE server_id='fixture-service' AND profile_uuid=$1`, badID); err != nil {
					t.Error(err)
				}
			})
			assertRefused(t, badID)
		})
		t.Run("unknown ADE field", func(t *testing.T) {
			// A definition outside the closed export shape must not leave a tree.
			mustExec(`UPDATE mdm_ade_profiles SET definition=definition||'{"password":"not-exported-profile-value"}'::jsonb WHERE server_id='fixture-service'`)
			assertRefused(t, "not-exported-profile-value")
		})
	})

}
