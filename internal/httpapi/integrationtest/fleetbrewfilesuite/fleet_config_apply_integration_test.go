package fleetbrewfilesuite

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
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// The apply fixture wires the production token authority, group and Brewfile
// services, validator, loader, planner and apply engine into the real router.
// Nothing on the request path is mocked; console writes use the domain services.
type fleetApplyFixture struct {
	t           *testing.T
	ctx         context.Context
	h           *testdb.Harness
	router      http.Handler
	compose     func(oidcSessionAuthority bool) http.Handler
	composeWith func(oidcSessionAuthority bool, configure func(*httpapi.RouterConfig)) http.Handler
	tokens      *apitoken.Service
	policy      *policy.Service
	groups      *groups.Service
	brews       *brewfile.Service
	owner       auth.Session
	instance    string
	export      apitoken.Minted
	plan        apitoken.Minted
	apply       apitoken.Minted
}

func newFleetApplyFixture(t *testing.T) *fleetApplyFixture {
	t.Helper()
	return newFleetApplyFixtureWith(t, nil, nil)
}

// newFleetApplyFixtureWith lets a test wrap the real wrapping-key provider or
// audit appender to inject a failure inside policy publication.
func newFleetApplyFixtureWith(t *testing.T, wrapKeys func(policy.WrappingKeyProvider) policy.WrappingKeyProvider, appender audit.Appender) *fleetApplyFixture {
	t.Helper()
	return newFleetApplyFixtureWithPool(t, wrapKeys, appender, 0)
}

// newFleetApplyFixtureWithPool optionally runs every service on a dedicated
// pool capped at maxConns, to prove apply never needs two connections.
func newFleetApplyFixtureWithPool(t *testing.T, wrapKeys func(policy.WrappingKeyProvider) policy.WrappingKeyProvider, appender audit.Appender, maxConns int32) *fleetApplyFixture {
	t.Helper()
	ctx := context.Background()
	h := startAPITokenHarness(t)
	// Policy publication needs the configured instance origin, as at startup.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE brewmdm_instance_identity SET public_origin='https://console.example.test' WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	pool := h.ApplicationPool()
	if maxConns > 0 {
		config := pool.Config().Copy()
		config.MaxConns = maxConns
		config.MinConns = 0
		capped, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(capped.Close)
		pool = capped
	}
	f := &fleetApplyFixture{t: t, ctx: ctx, h: h, owner: seedAPITokenBrowserSession(ctx, t, h, authz.Owner)}
	var err error
	if f.tokens, err = apitoken.NewService(pool); err != nil {
		t.Fatal(err)
	}
	display, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	f.groups = groups.NewService(pool, groups.Limits{PageItems: 50, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20, NameUTF8Bytes: display.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: display.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: 100})
	f.brews = brewfile.NewService(pool, nil)
	read, err := fleetconfig.NewService(pool, fleetconfig.Limits{MaximumTargets: 100})
	if err != nil {
		t.Fatal(err)
	}
	material := sha256.Sum256([]byte("fleet apply test policy wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	if wrapKeys != nil {
		keys = wrapKeys(keys)
	}
	if appender == nil {
		appender = audit.NewPostgresAppender()
	}
	policyService := policy.NewService(pool, keys, appender)
	f.policy = policyService
	applyService, err := fleetconfig.NewApplyService(pool, fleetconfig.Limits{MaximumTargets: 100}, f.tokens, f.groups, f.brews, policyService, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	f.composeWith = func(oidcSessionAuthority bool, configure func(*httpapi.RouterConfig)) http.Handler {
		t.Helper()
		config := httpapi.RouterConfig{
			ReleaseVersion:       "fleet-apply-test",
			Ready:                fleetHTTPReady{},
			OIDCSessionAuthority: oidcSessionAuthority,
			FleetConfig:          &httpapi.FleetConfigRoutesConfig{Tokens: f.tokens, Service: read, Sessions: ownerWaveTwoSessionsStub{session: f.owner}, ExpectedOrigin: "https://console.example.test"},
			FleetConfigApply:     &httpapi.FleetConfigApplyRoutesConfig{Service: applyService},
		}
		if configure != nil {
			configure(&config)
		}
		router, err := httpapi.NewRouter(config)
		if err != nil {
			t.Fatal(err)
		}
		return router
	}
	f.compose = func(oidcSessionAuthority bool) http.Handler {
		t.Helper()
		return f.composeWith(oidcSessionAuthority, nil)
	}
	f.router = f.compose(false)
	f.export, f.plan, f.apply = f.mint(f.owner, apitoken.FleetConfigExport), f.mint(f.owner, apitoken.FleetConfigPlan), f.mint(f.owner, apitoken.FleetConfigApply)
	if err = pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&f.instance); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fleetApplyFixture) mint(session auth.Session, scope apitoken.Scope) apitoken.Minted {
	f.t.Helper()
	minted, err := f.tokens.Mint(f.ctx, session, apitoken.MintInput{Name: "fleet " + string(scope), Scopes: []apitoken.Scope{scope}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		f.t.Fatal(err)
	}
	return minted
}

func (f *fleetApplyFixture) post(route, secret, key string, body []byte, mutate func(*http.Request)) *httptest.ResponseRecorder {
	f.t.Helper()
	request := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/fleet-config/"+route, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if secret != "" {
		request.Header.Set("Authorization", "Bearer "+secret)
	}
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	if mutate != nil {
		mutate(request)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	if response.Header().Get("Cache-Control") != "no-store" {
		f.t.Fatal("cacheable fleet response")
	}
	return response
}

func (f *fleetApplyFixture) endpoint() string {
	f.t.Helper()
	id := uuid.New()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$3,'test','active',$2,now(),'macos','/opt/homebrew')`, id, f.owner.UserID, "Mac "+id.String()); err != nil {
		f.t.Fatal(err)
	}
	return id.String()
}

func digestOf(value string) []byte { sum := sha256.Sum256([]byte(value)); return sum[:] }

// consoleGroup goes through the browser domain mutation, not SQL.
func (f *fleetApplyFixture) consoleGroup(name string, members ...string) string {
	f.t.Helper()
	result, err := f.groups.Create(f.ctx, groups.CreateInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Name: name, EndpointIDs: members, IdempotencyDigest: digestOf("create " + name), RequestFingerprint: digestOf("fingerprint " + name)})
	if err != nil {
		f.t.Fatal(err)
	}
	return result.Group.ID
}

func (f *fleetApplyFixture) consoleBrewfile(name, source string) string {
	f.t.Helper()
	set, err := f.brews.Create(f.ctx, f.owner, brewfile.CreateInput{Name: name, Source: source})
	if err != nil {
		f.t.Fatal(err)
	}
	return set.ID
}

type applyResource struct {
	kind, key string
	spec      any
}

var applyDirectories = map[string]string{"StaticGroup": "resources/static-groups/", "DynamicGroup": "resources/dynamic-groups/", "Brewfile": "resources/brewfiles/"}

func (f *fleetApplyFixture) bundle(scope fleetconfig.Scope, resources ...applyResource) fleetconfig.PlanRequest {
	f.t.Helper()
	type ref struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	refs := []ref{}
	files := []fleetconfig.TransportFile{}
	for _, resource := range resources {
		document := map[string]any{"apiVersion": fleetconfig.APIVersion, "kind": resource.kind, "key": resource.key, "desiredState": "absent"}
		if resource.spec != nil {
			document["desiredState"] = "present"
			document["spec"] = resource.spec
		}
		raw, err := json.Marshal(document)
		if err != nil {
			f.t.Fatal(err)
		}
		path := applyDirectories[resource.kind] + resource.key + ".json"
		sum := sha256.Sum256(raw)
		refs = append(refs, ref{Path: path, SHA256: hex.EncodeToString(sum[:])})
		files = append(files, fleetconfig.TransportFile{Path: path, ContentBase64: base64.StdEncoding.EncodeToString(raw)})
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Path < refs[j].Path })
	root, err := json.Marshal(map[string]any{"apiVersion": fleetconfig.APIVersion, "kind": "Fleet", "instance": f.instance, "sourceRevision": "0123456789abcdef0123456789abcdef01234567", "scope": scope, "resources": refs})
	if err != nil {
		f.t.Fatal(err)
	}
	return fleetconfig.PlanRequest{Root: fleetconfig.TransportFile{Path: "fleet.json", ContentBase64: base64.StdEncoding.EncodeToString(root)}, Files: files}
}

func (f *fleetApplyFixture) planOf(bundle fleetconfig.PlanRequest) fleetconfig.Plan {
	f.t.Helper()
	raw, _ := json.Marshal(bundle)
	response := f.post("plan", f.plan.Secret, "", raw, nil)
	if response.Code != 200 {
		f.t.Fatalf("plan=%d %s", response.Code, response.Body.String())
	}
	var plan fleetconfig.Plan
	if err := json.Unmarshal(response.Body.Bytes(), &plan); err != nil {
		f.t.Fatal(err)
	}
	return plan
}

func applyBody(bundle fleetconfig.PlanRequest, plan fleetconfig.Plan) []byte {
	raw, _ := json.Marshal(map[string]any{"root": bundle.Root, "files": bundle.Files, "planDigest": plan.PlanDigest, "bundleDigest": plan.BundleDigest, "sourceRevision": plan.SourceRevision, "expiresAt": plan.ExpiresAt})
	return raw
}

func actions(plan fleetconfig.Plan) map[string]string {
	result := map[string]string{}
	for _, entry := range plan.Entries {
		result[entry.Key] = entry.Action
	}
	return result
}

// witness covers every public table except the separately committed token use
// evidence, so a refused apply proves that no domain, ledger or policy row moved.
func (f *fleetApplyFixture) witness(prefix string) string {
	f.t.Helper()
	return f.h.PublicTableWitness(f.ctx, f.t, prefix, "api_tokens", "api_token_scopes", "api_token_audit_events")
}

// requireSignedRevisions checks the observable policy head: the number of
// complete signed baselines, the fleet head, minter attribution, and that
// every activation-time device bundle verifies against the signing root.
func (f *fleetApplyFixture) requireSignedRevisions(baselines, fleetHead int64) {
	f.t.Helper()
	pool := f.h.ApplicationPool()
	var count, head, foreign int64
	if err := pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM policy_baselines),(SELECT current_baseline_revision FROM policy_state WHERE singleton),(SELECT count(*) FROM policy_baselines WHERE activated_by_owner_user_id<>$1)`, f.owner.UserID).Scan(&count, &head, &foreign); err != nil {
		f.t.Fatal(err)
	}
	if count != baselines || head != fleetHead || foreign != 0 {
		f.t.Fatalf("baselines=%d head=%d foreign=%d, want %d/%d/0", count, head, foreign, baselines, fleetHead)
	}
	// Every stored payload hashes to its recorded digest.
	var mismatched int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM policy_baselines WHERE sha256(canonical_payload) <> canonical_payload_digest`).Scan(&mismatched); err != nil || mismatched != 0 {
		f.t.Fatalf("baseline payload digest mismatches=%d %v", mismatched, err)
	}
	rows, err := pool.Query(f.ctx, `SELECT bundle.transport,root.public_key,baseline.canonical_payload_digest,baseline.revision FROM policy_effective_bundles AS bundle JOIN policy_signing_roots AS root ON root.epoch=bundle.signing_epoch JOIN policy_baselines AS baseline ON baseline.revision=bundle.baseline_revision`)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	verified := 0
	for rows.Next() {
		var transport, publicKey, payloadDigest []byte
		var revision int64
		if err := rows.Scan(&transport, &publicKey, &payloadDigest, &revision); err != nil {
			f.t.Fatal(err)
		}
		decoded, err := protocol.DecodeEffectivePolicyTransportV2(transport)
		if err != nil || len(decoded.Signatures) != 1 {
			f.t.Fatalf("bundle decode %v", err)
		}
		// The signed envelope names exactly the stored baseline payload.
		if decoded.CanonicalPayloadSHA256 != base64.RawURLEncoding.EncodeToString(payloadDigest) || int64(decoded.BaselineRevision) != revision { // #nosec G115 -- test-local revisions are small.
			f.t.Fatalf("bundle payload digest %s / revision %d does not name baseline %d", decoded.CanonicalPayloadSHA256, decoded.BaselineRevision, revision)
		}
		envelope := protocol.EffectivePolicySignedEnvelopeV2{InstanceID: decoded.InstanceID, DeviceID: decoded.DeviceID, BaselineRevision: decoded.BaselineRevision, EffectiveRevision: decoded.EffectiveRevision, SigningKeyEpoch: decoded.SigningKeyEpoch, IssuedAt: decoded.IssuedAt, CanonicalPayloadSHA256: decoded.CanonicalPayloadSHA256, CanonicalPayloadLength: decoded.CanonicalPayloadLength}
		ok, err := protocol.VerifyEffectivePolicySignatureV2(base64.RawURLEncoding.EncodeToString(publicKey), decoded.Signatures[0].Signature, envelope)
		if err != nil || !ok {
			f.t.Fatalf("bundle signature verified=%t %v", ok, err)
		}
		verified++
	}
	// Scoped activations issue no activation-time bundles; a fleet head does.
	if rows.Err() != nil || (fleetHead > 0 && verified == 0) {
		f.t.Fatalf("verified bundles=%d %v", verified, rows.Err())
	}
}

func requireApplyError(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if response.Code != status || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Error != code {
		t.Fatalf("apply=%d %s, want %d %s", response.Code, response.Body.String(), status, code)
	}
}

func staticSpec(name string, members ...string) map[string]any {
	if members == nil {
		members = []string{}
	}
	return map[string]any{"name": name, "members": members}
}

var macRule = map[string]any{"predicate": map[string]any{"fact": "platform", "op": "equals", "value": "macos"}}

func TestFleetConfigApplyHTTPCommitsExactPlanReplaysAndDeletesOnlyExplicitly(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	e1, e2 := f.endpoint(), f.endpoint()
	legacy := f.consoleGroup("Legacy", e1)
	base := f.consoleBrewfile("Base", "brew \"wget\"\n")
	legacyKey, baseKey := "imported-staticgroup-"+legacy, "imported-brewfile-"+base
	complete := fleetconfig.Scope{Mode: "complete"}
	desired := []applyResource{
		{"StaticGroup", legacyKey, staticSpec("Legacy renamed", e1, e2)},
		{"StaticGroup", "engineering", staticSpec("Engineering", e1)},
		{"DynamicGroup", "macs", map[string]any{"name": "Macs", "rule": macRule}},
		{"Brewfile", "tools", map[string]any{"name": "Tools", "entries": []any{map[string]any{"kind": "brew", "value": "git"}}, "authoritative": false}},
	}
	bundle := f.bundle(complete, desired...)
	plan := f.planOf(bundle)
	if got := actions(plan); got[legacyKey] != "update" || got["engineering"] != "create" || got["macs"] != "create" || got["tools"] != "create" || got[baseKey] != "unmanaged" {
		t.Fatalf("plan actions %v", got)
	}
	policyBefore := f.witness("policy_")
	body := applyBody(bundle, plan)
	response := f.post("apply", f.apply.Secret, "apply-key-0000001", body, nil)
	if response.Code != 200 || response.Header().Get("Idempotency-Replayed") != "" {
		t.Fatalf("apply=%d %s", response.Code, response.Body.String())
	}
	receiptBytes := append([]byte(nil), response.Body.Bytes()...)
	if bytes.Contains(receiptBytes, []byte(f.apply.Secret)) || bytes.Contains(receiptBytes, []byte(strings.TrimPrefix(f.apply.Secret, "bmdm_"))) {
		t.Fatal("receipt carries bearer material")
	}
	var receipt fleetconfig.ApplyReceipt
	if err := json.Unmarshal(receiptBytes, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.TokenID != f.apply.Token.ID || receipt.TokenScope != "fleet-config:apply" || receipt.PlanDigest != plan.PlanDigest || receipt.BundleDigest != plan.BundleDigest || receipt.SourceRevision != plan.SourceRevision || len(receipt.Mutations) != 4 {
		t.Fatalf("receipt %+v", receipt)
	}
	for _, mutation := range receipt.Mutations {
		if mutation.ResultingRevision == nil || (mutation.Action == "create") != (mutation.ObservedRevision == nil) {
			t.Fatalf("mutation %+v", mutation)
		}
		if mutation.Key == legacyKey && (*mutation.ObservedRevision != 1 || *mutation.ResultingRevision != 2) {
			t.Fatalf("legacy revision %+v", mutation)
		}
	}
	// Domain rows carry the minting user; the ledger binds the token identity.
	var minted, tokenID, groupAuthor, revisionAuthor string
	var ledgerMutations int
	if err := pool.QueryRow(f.ctx, `SELECT r.minted_by_user_id::text,r.token_id::text,(SELECT count(*) FROM fleet_config_apply_mutations m WHERE m.receipt_id=r.id),g.created_by_user_id::text,v.created_by_user_id::text FROM fleet_config_apply_receipts r JOIN fleet_config_resource_keys k ON k.receipt_id=r.id AND k.resource_key='engineering' JOIN device_groups g ON g.id=k.resource_id JOIN device_group_revisions v ON v.group_id=g.id AND v.revision=1`).Scan(&minted, &tokenID, &ledgerMutations, &groupAuthor, &revisionAuthor); err != nil {
		t.Fatal(err)
	}
	if minted != f.owner.UserID || tokenID != f.apply.Token.ID || groupAuthor != f.owner.UserID || revisionAuthor != f.owner.UserID || ledgerMutations != 4 {
		t.Fatalf("attribution minted=%s token=%s group=%s revision=%s mutations=%d", minted, tokenID, groupAuthor, revisionAuthor, ledgerMutations)
	}
	var members []string
	if err := pool.QueryRow(f.ctx, `SELECT array_agg(endpoint_id::text ORDER BY endpoint_id) FROM device_group_memberships m JOIN device_groups g ON g.id=m.group_id AND m.revision=g.current_revision WHERE g.id=$1 AND g.name='Legacy renamed'`, legacy).Scan(&members); err != nil || len(members) != 2 {
		t.Fatalf("legacy members %v %v", members, err)
	}
	var uses int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=$1 AND operation='use' AND actor_token_id=$1`, f.apply.Token.ID).Scan(&uses); err != nil || uses != 1 {
		t.Fatalf("token use audit=%d %v", uses, err)
	}
	// AC3: the one fleet-wide Brewfile published exactly one complete signed
	// revision, attributed to the minter and bound to this receipt.
	if policyBefore == f.witness("policy_") {
		t.Fatal("apply published no policy")
	}
	f.requireSignedRevisions(1, 1)
	var toolsRevision *uint64
	for _, mutation := range receipt.Mutations {
		if mutation.Key == "tools" {
			toolsRevision = mutation.PolicyRevision
		} else if mutation.PolicyRevision != nil {
			t.Fatalf("non-Brewfile mutation bound a policy %+v", mutation)
		}
	}
	if toolsRevision == nil || *toolsRevision != 1 {
		t.Fatalf("tools policy revision %v", toolsRevision)
	}
	var compiled, ledgerRevision int64
	if err := pool.QueryRow(f.ctx, `SELECT b.compiled_policy_revision,m.policy_revision FROM brewfiles b JOIN fleet_config_resource_keys k ON k.resource_id=b.id AND k.resource_key='tools' JOIN fleet_config_apply_mutations m ON m.resource_key='tools'`).Scan(&compiled, &ledgerRevision); err != nil || compiled != 1 || ledgerRevision != 1 {
		t.Fatalf("compiled=%d ledger=%d %v", compiled, ledgerRevision, err)
	}
	// Persisted keys outrank derived keys: the same bundle now plans all noop.
	for _, entry := range f.planOf(bundle).Entries {
		if entry.Key == baseKey {
			if entry.Action != "unmanaged" {
				t.Fatalf("omitted resource %s", entry.Action)
			}
			continue
		}
		if entry.Action != "noop" {
			t.Fatalf("not converged: %s %s", entry.Key, entry.Action)
		}
	}
	// An identical retry returns the original immutable bytes and writes nothing.
	ledger := f.witness("fleet_config_")
	domain := f.witness("device_group")
	replay := f.post("apply", f.apply.Secret, "apply-key-0000001", body, nil)
	if replay.Code != 200 || replay.Header().Get("Idempotency-Replayed") != "true" || !bytes.Equal(replay.Body.Bytes(), receiptBytes) {
		t.Fatalf("replay=%d %s", replay.Code, replay.Body.String())
	}
	if f.witness("fleet_config_") != ledger || f.witness("device_group") != domain {
		t.Fatal("replay wrote state")
	}
	// The same key with any changed request digest fails closed.
	changed := applyBody(bundle, f.planOf(bundle))
	requireApplyError(t, f.post("apply", f.apply.Secret, "apply-key-0000001", changed, nil), 409, "idempotency-conflict")

	// Apply deletes only unreferenced resources. tools is compiled into the
	// live fleet head, and a live compiled policy revision is a reference, so
	// its explicit deletion refuses the whole apply and nothing moves.
	toolsSpec := desired[3].spec
	desired[3] = applyResource{"Brewfile", "tools", nil}
	bundle = f.bundle(complete, desired...)
	plan = f.planOf(bundle)
	if got := actions(plan); got["tools"] != "delete" || got[baseKey] != "unmanaged" {
		t.Fatalf("delete plan %v", got)
	}
	live := f.witness("")
	requireApplyError(t, f.post("apply", f.apply.Secret, "apply-key-0000002", applyBody(bundle, plan), nil), 409, "resource-in-use")
	if f.witness("") != live {
		t.Fatal("refused live-policy deletion changed state")
	}
	// A later fleet Brewfile moves the head; tools no longer governs devices.
	toolsTwo := applyResource{"Brewfile", "tools-two", map[string]any{"name": "Tools two", "entries": []any{map[string]any{"kind": "brew", "value": "wget"}}, "authoritative": false}}
	headMove := f.bundle(complete, append(append([]applyResource{}, desired[:3]...), applyResource{"Brewfile", "tools", toolsSpec}, toolsTwo)...)
	if response = f.post("apply", f.apply.Secret, "apply-key-0000005", applyBody(headMove, f.planOf(headMove)), nil); response.Code != 200 {
		t.Fatalf("head move apply=%d %s", response.Code, response.Body.String())
	}
	f.requireSignedRevisions(2, 2)
	// Explicit absence now deletes; omission (Base) never does.
	bundle = f.bundle(complete, append(append([]applyResource{}, desired...), toolsTwo)...)
	plan = f.planOf(bundle)
	if got := actions(plan); got["tools"] != "delete" || got[baseKey] != "unmanaged" {
		t.Fatalf("delete plan %v", got)
	}
	response = f.post("apply", f.apply.Secret, "apply-key-0000006", applyBody(bundle, plan), nil)
	if response.Code != 200 {
		t.Fatalf("delete apply=%d %s", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || len(receipt.Mutations) != 1 || receipt.Mutations[0].Action != "delete" || receipt.Mutations[0].ResultingRevision != nil {
		t.Fatalf("delete receipt %s", response.Body.String())
	}
	var tools, bases, keys int
	if err := pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM brewfiles WHERE name='Tools'),(SELECT count(*) FROM brewfiles WHERE id=$1),(SELECT count(*) FROM fleet_config_resource_keys WHERE resource_key='tools')`, base).Scan(&tools, &bases, &keys); err != nil || tools != 0 || bases != 1 || keys != 0 {
		t.Fatalf("delete tools=%d base=%d key=%d %v", tools, bases, keys, err)
	}
	// A deletion publishes nothing.
	f.requireSignedRevisions(2, 2)

	// A retained reference refuses the whole apply: the pinned Brewfile keeps
	// engineering's revision, so its explicit deletion is resource-in-use.
	pinned := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"engineering", "pinned"}},
		applyResource{"StaticGroup", "engineering", staticSpec("Engineering", e1)},
		applyResource{"Brewfile", "pinned", map[string]any{"name": "Pinned", "entries": []any{map[string]any{"kind": "brew", "value": "jq"}}, "authoritative": false, "target": map[string]any{"kind": "StaticGroup", "key": "engineering", "revision": 1, "priority": 10}}})
	if response = f.post("apply", f.apply.Secret, "apply-key-0000003", applyBody(pinned, f.planOf(pinned)), nil); response.Code != 200 {
		t.Fatalf("pinned apply=%d %s", response.Code, response.Body.String())
	}
	// The scoped Brewfile is one scoped signed revision; the fleet head stays.
	f.requireSignedRevisions(3, 2)
	var scoped int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM policy_scoped_activations WHERE baseline_revision=3 AND selector_kind='group' AND group_revision=1 AND group_priority=10`).Scan(&scoped); err != nil || scoped != 1 {
		t.Fatalf("scoped activation=%d %v", scoped, err)
	}
	orphan := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"engineering"}}, applyResource{"StaticGroup", "engineering", nil})
	plan = f.planOf(orphan)
	if actions(plan)["engineering"] != "delete" {
		t.Fatalf("orphan plan %v", actions(plan))
	}
	all := f.witness("")
	requireApplyError(t, f.post("apply", f.apply.Secret, "apply-key-0000004", applyBody(orphan, plan), nil), 409, "resource-in-use")
	if f.witness("") != all {
		t.Fatal("refused deletion changed state")
	}
	// Another feature's per-group setting is never cascaded away (minor 1).
	var macs string
	if err := pool.QueryRow(f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key='macs'`).Scan(&macs); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(f.ctx, `INSERT INTO device_group_diagnostics_levels(group_id,daemon_level,containment_level,root_helper_level,issued_at,expires_at,set_by_user_id) VALUES($1,'debug','info','info',clock_timestamp(),clock_timestamp()+interval '1 day',$2)`, macs, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	dropMacs := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"macs"}}, applyResource{"DynamicGroup", "macs", nil})
	all = f.witness("")
	requireApplyError(t, f.post("apply", f.apply.Secret, "apply-key-0000007", applyBody(dropMacs, f.planOf(dropMacs)), nil), 409, "resource-in-use")
	if f.witness("") != all {
		t.Fatal("refused setting-bearing deletion changed state")
	}
	if _, err := pool.Exec(f.ctx, `DELETE FROM device_group_diagnostics_levels WHERE group_id=$1`, macs); err != nil {
		t.Fatal(err)
	}
	if response = f.post("apply", f.apply.Secret, "apply-key-0000008", applyBody(dropMacs, f.planOf(dropMacs)), nil); response.Code != 200 {
		t.Fatalf("unreferenced group delete=%d %s", response.Code, response.Body.String())
	}
	// AC5: every committed mutation and every published revision is audited
	// with the minter as actor and the token identity and scope as facts.
	var applied, activated, foreign int
	if err := pool.QueryRow(f.ctx, `SELECT
		(SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND actor_user_id=$1 AND data->>'tokenId'=$2 AND data->>'tokenScope'='fleet-config:apply'),
		(SELECT count(*) FROM audit_events WHERE event_type='policy.activated' AND actor_user_id=$1 AND data->>'tokenId'=$2 AND data->>'tokenScope'='fleet-config:apply'),
		(SELECT count(*) FROM audit_events WHERE (event_type='fleet-config.resource.applied' OR event_type='policy.activated') AND (data->>'tokenId' IS DISTINCT FROM $2))`, f.owner.UserID, f.apply.Token.ID).Scan(&applied, &activated, &foreign); err != nil {
		t.Fatal(err)
	}
	// 4 first-apply mutations + tools-two + tools delete + pinned + macs delete.
	if applied != 8 || activated != 3 || foreign != 0 {
		t.Fatalf("audit applied=%d activated=%d foreign=%d", applied, activated, foreign)
	}
}

func TestFleetConfigApplyHTTPRollsBackEveryResourceOnLateFailure(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	f.consoleGroup("Taken")
	target := f.consoleGroup("Target")
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO device_group_brewfile_priorities(group_id,priority,assigned_by_user_id,assigned_at) VALUES($1,20,$2,clock_timestamp())`, target, f.owner.UserID); err != nil {
		t.Fatal(err)
	}
	complete := fleetconfig.Scope{Mode: "complete"}
	for _, test := range []struct {
		name      string
		resources []applyResource
		status    int
		code      string
	}{
		// The valid first group is executed before the case-insensitive name
		// collision; nothing of it may survive.
		{"later domain conflict", []applyResource{{"StaticGroup", "alpha", staticSpec("Alpha")}, {"StaticGroup", "omega", staticSpec("taken")}}, 409, "resource-conflict"},
		// A Brewfile whose priority disagrees with the group's assignment is
		// refused by the domain seam only at apply, after both groups ran.
		{"later Brewfile refusal", []applyResource{{"StaticGroup", "alpha", staticSpec("Alpha")}, {"DynamicGroup", "beta", map[string]any{"name": "Beta", "rule": macRule}}, {"Brewfile", "late", map[string]any{"name": "Late", "entries": []any{map[string]any{"kind": "brew", "value": "git"}}, "authoritative": false, "target": map[string]any{"kind": "StaticGroup", "key": "imported-staticgroup-" + target, "revision": 1, "priority": 30}}}}, 422, "unrepresentable-resource"},
	} {
		t.Run(test.name, func(t *testing.T) {
			all := append([]applyResource{{"StaticGroup", "imported-staticgroup-" + target, staticSpec("Target")}}, test.resources...)
			bundle := f.bundle(complete, all...)
			plan := f.planOf(bundle)
			before := f.witness("")
			requireApplyError(t, f.post("apply", f.apply.Secret, "rollback-"+strings.ReplaceAll(test.name, " ", "-"), applyBody(bundle, plan), nil), test.status, test.code)
			if after := f.witness(""); after != before {
				t.Fatalf("partial apply survived rollback:\n%s\n%s", before, after)
			}
		})
	}
}

func TestFleetConfigApplyHTTPRefusesConsoleConcurrentWrites(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	group := f.consoleGroup("Shared")
	key := "imported-staticgroup-" + group
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"StaticGroup", key, staticSpec("Shared by code")})
	stale := f.planOf(bundle)
	// A console revision committed after the plan changes the observed revision.
	if _, err := f.groups.Revise(f.ctx, groups.ReviseInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: group, Name: "Shared by console", IdempotencyDigest: digestOf("revise"), RequestFingerprint: digestOf("revise fingerprint")}); err != nil {
		t.Fatal(err)
	}
	before := f.witness("")
	requireApplyError(t, f.post("apply", f.apply.Secret, "concurrent-key-01", applyBody(bundle, stale), nil), 409, "stale-plan")
	if f.witness("") != before {
		t.Fatal("stale apply wrote state")
	}
	// An in-flight console write holding the group row: apply waits behind it,
	// then fails closed rather than overwriting the newer committed state.
	fresh := f.planOf(bundle)
	console, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = console.Rollback(f.ctx) }()
	if _, err = console.Exec(f.ctx, `UPDATE device_groups SET updated_at=clock_timestamp() WHERE id=$1`, group); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.post("apply", f.apply.Secret, "concurrent-key-02", applyBody(bundle, fresh), nil) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		var waiting int
		if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%FOR UPDATE%' AND $1::int = ANY(pg_blocking_pids(pid))`, int64(console.Conn().PgConn().PID())).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("apply never waited on the console row lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = console.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	response := <-done
	requireApplyError(t, response, 409, "apply-conflict")
	var receipts int
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM fleet_config_apply_receipts`).Scan(&receipts); err != nil || receipts != 0 {
		t.Fatalf("receipts=%d %v", receipts, err)
	}
	if response = f.post("apply", f.apply.Secret, "concurrent-key-03", applyBody(bundle, f.planOf(bundle)), nil); response.Code != 200 {
		t.Fatalf("replanned apply=%d %s", response.Code, response.Body.String())
	}
}

func TestFleetConfigApplyHTTPRevalidatesTokenAuthority(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"StaticGroup", "engineering", staticSpec("Engineering")})
	plan := f.planOf(bundle)
	body := applyBody(bundle, plan)
	refused := func(name, secret string, status int, mutate func(*http.Request)) {
		t.Helper()
		before := f.witness("")
		response := f.post("apply", secret, "token-key-"+strings.ReplaceAll(name, " ", "-"), body, mutate)
		if response.Code != status {
			t.Fatalf("%s: apply=%d %s, want %d", name, response.Code, response.Body.String(), status)
		}
		if f.witness("") != before {
			t.Fatalf("%s: refused apply wrote state", name)
		}
	}
	expired := f.mint(f.owner, apitoken.FleetConfigApply)
	if _, err := pool.Exec(f.ctx, `UPDATE api_tokens SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, expired.Token.ID); err != nil {
		t.Fatal(err)
	}
	refused("expired", expired.Secret, 401, nil)
	revoked := f.mint(f.owner, apitoken.FleetConfigApply)
	if err := f.tokens.Revoke(f.ctx, f.owner, revoked.Token.ID); err != nil {
		t.Fatal(err)
	}
	refused("revoked", revoked.Secret, 401, nil)
	// A token whose apply scope predates the fresh-capability mint gate.
	legacy := f.mint(f.owner, apitoken.FleetConfigApply)
	if _, err := pool.Exec(f.ctx, `UPDATE api_tokens SET apply_mint_gated=false WHERE id=$1`, legacy.Token.ID); err != nil {
		t.Fatal(err)
	}
	refused("minted before gate", legacy.Secret, 403, nil)
	demotedOwner := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Owner)
	demoted := f.mint(demotedOwner, apitoken.FleetConfigApply)
	if _, err := pool.Exec(f.ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, demotedOwner.UserID); err != nil {
		t.Fatal(err)
	}
	refused("minter lost capability", demoted.Secret, 403, nil)
	// M3: a groups-only apply re-checks the minter in its transaction too.
	disabledOwner := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Owner)
	disabled := f.mint(disabledOwner, apitoken.FleetConfigApply)
	if _, err := pool.Exec(f.ctx, `UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, disabledOwner.UserID); err != nil {
		t.Fatal(err)
	}
	refused("disabled minter", disabled.Secret, 403, nil)
	endedOwner := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Owner)
	ended := f.mint(endedOwner, apitoken.FleetConfigApply)
	if _, err := pool.Exec(f.ctx, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, endedOwner.UserID); err != nil {
		t.Fatal(err)
	}
	refused("minter whose identity ended", ended.Secret, 403, nil)
	refused("export scope", f.export.Secret, 403, nil)
	refused("plan scope", f.plan.Secret, 403, nil)
	refused("no bearer", "", 401, nil)
	refused("browser session", "", 403, func(r *http.Request) { r.Header.Set("Cookie", "__Host-brewmdm-session=x") })
	refused("ambiguous", f.apply.Secret, 400, func(r *http.Request) { r.Header.Set("Cookie", "__Host-brewmdm-csrf=x") })
	refused("short idempotency key", f.apply.Secret, 400, func(r *http.Request) { r.Header.Set("Idempotency-Key", "short") })
	// Mint authority: only a fresh session holding the live apply capability.
	operator := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Operator)
	if _, err := f.tokens.Mint(f.ctx, operator, apitoken.MintInput{Name: "operator apply", Scopes: []apitoken.Scope{apitoken.FleetConfigApply}, ExpiresAt: time.Now().Add(time.Hour)}); err == nil {
		t.Fatal("operator minted an apply token")
	}
	staleOwner := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Owner)
	if _, err := pool.Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, staleOwner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.tokens.Mint(f.ctx, staleOwner, apitoken.MintInput{Name: "stale apply", Scopes: []apitoken.Scope{apitoken.FleetConfigApply}, ExpiresAt: time.Now().Add(time.Hour)}); err == nil {
		t.Fatal("stale session minted an apply token")
	}
	if response := f.post("apply", f.apply.Secret, "token-key-valid-0001", body, nil); response.Code != 200 {
		t.Fatalf("valid apply=%d %s", response.Code, response.Body.String())
	}
}

// lookupFailingKeys fails exactly one signing-root open. The first fleet
// publication generates and stores the signing root in the same transaction
// before opening it, so the failure lands after custody writes.
type lookupFailingKeys struct {
	policy.WrappingKeyProvider
	calls  atomic.Int32
	failOn int32
}

func (keys *lookupFailingKeys) Lookup(ctx context.Context, version uint32) ([]byte, error) {
	if keys.calls.Add(1) == keys.failOn {
		return nil, errors.New("injected signing-root open failure")
	}
	return keys.WrappingKeyProvider.Lookup(ctx, version)
}

// failingPublishAudit fails inside publication, after the baseline row, the
// head advance and the activation-time signed device bundles were written.
type failingPublishAudit struct{}

func (failingPublishAudit) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("injected audit failure")
}

func TestFleetConfigApplyHTTPPublishesOnlyCompleteSignedRevisions(t *testing.T) {
	t.Parallel()
	brewSpec := func(name, value string, target map[string]any) map[string]any {
		spec := map[string]any{"name": name, "entries": []any{map[string]any{"kind": "brew", "value": value}}, "authoritative": false}
		if target != nil {
			spec["target"] = target
		}
		return spec
	}
	t.Run("signing-root open fails after the root is generated", func(t *testing.T) {
		keys := &lookupFailingKeys{failOn: 1}
		f := newFleetApplyFixtureWith(t, func(inner policy.WrappingKeyProvider) policy.WrappingKeyProvider {
			keys.WrappingKeyProvider = inner
			return keys
		}, nil)
		f.endpoint()
		group := f.consoleGroup("Scoped")
		groupKey := "imported-staticgroup-" + group
		bundle := f.bundle(fleetconfig.Scope{Mode: "complete"},
			applyResource{"StaticGroup", groupKey, staticSpec("Scoped")},
			applyResource{"Brewfile", "fleet-tools", brewSpec("Fleet tools", "git", nil)},
			applyResource{"Brewfile", "scoped-tools", brewSpec("Scoped tools", "jq", map[string]any{"kind": "StaticGroup", "key": groupKey, "revision": 1, "priority": 5})})
		plan := f.planOf(bundle)
		before := f.witness("")
		requireApplyError(t, f.post("apply", f.apply.Secret, "publish-root-fail-1", applyBody(bundle, plan), nil), 503, "unavailable")
		if keys.calls.Load() != 1 {
			t.Fatalf("signing-root opens=%d, want exactly the failing fleet open", keys.calls.Load())
		}
		if after := f.witness(""); after != before {
			t.Fatalf("a signed revision survived the failed apply:\n%s\n%s", before, after)
		}
		f.requireSignedRevisions(0, 0)
		if response := f.post("apply", f.apply.Secret, "publish-root-fail-2", applyBody(bundle, f.planOf(bundle)), nil); response.Code != 200 {
			t.Fatalf("retry apply=%d %s", response.Code, response.Body.String())
		}
		f.requireSignedRevisions(2, 1)
	})
	t.Run("failure inside publication", func(t *testing.T) {
		f := newFleetApplyFixtureWith(t, nil, failingPublishAudit{})
		f.endpoint()
		bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "fleet-tools", brewSpec("Fleet tools", "git", nil)})
		plan := f.planOf(bundle)
		before := f.witness("")
		requireApplyError(t, f.post("apply", f.apply.Secret, "publish-mid-fail-1", applyBody(bundle, plan), nil), 503, "unavailable")
		if after := f.witness(""); after != before {
			t.Fatalf("a partial publication survived:\n%s\n%s", before, after)
		}
		f.requireSignedRevisions(0, 0)
	})
	t.Run("failure after a complete publish", func(t *testing.T) {
		f := newFleetApplyFixture(t)
		f.endpoint()
		group := f.consoleGroup("Pinned")
		groupKey := "imported-staticgroup-" + group
		pinned := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{groupKey, "pinned"}},
			applyResource{"StaticGroup", groupKey, staticSpec("Pinned")},
			applyResource{"Brewfile", "pinned", brewSpec("Pinned", "jq", map[string]any{"kind": "StaticGroup", "key": groupKey, "revision": 1, "priority": 7})})
		if response := f.post("apply", f.apply.Secret, "publish-after-fail-1", applyBody(pinned, f.planOf(pinned)), nil); response.Code != 200 {
			t.Fatalf("pinned apply=%d %s", response.Code, response.Body.String())
		}
		f.requireSignedRevisions(1, 0)
		// The fleet Brewfile publishes first; the explicit deletion of the still
		// referenced group then fails, and the new signed revision must go too.
		late := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{groupKey, "late-tools"}},
			applyResource{"StaticGroup", groupKey, nil},
			applyResource{"Brewfile", "late-tools", brewSpec("Late tools", "git", nil)})
		plan := f.planOf(late)
		if got := actions(plan); got[groupKey] != "delete" || got["late-tools"] != "create" {
			t.Fatalf("late plan %v", got)
		}
		before := f.witness("")
		requireApplyError(t, f.post("apply", f.apply.Secret, "publish-after-fail-2", applyBody(late, plan), nil), 409, "resource-in-use")
		if after := f.witness(""); after != before {
			t.Fatalf("published revision survived a later failure:\n%s\n%s", before, after)
		}
		f.requireSignedRevisions(1, 0)
	})
}

// serve runs one request without test assertions, so it is safe in goroutines.
func (f *fleetApplyFixture) serve(route, secret, key string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "https://console.example.test/api/v1/fleet-config/"+route, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+secret)
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

// M1: one apply uses one pooled connection and never parks one waiting for
// another apply, so concurrent applies beyond the pool size complete promptly
// and another route on the same pool is not starved.
func TestFleetConfigApplyHTTPConcurrentAppliesNeverExhaustThePool(t *testing.T) {
	t.Parallel()
	const maxConns, applies = 3, 8
	f := newFleetApplyFixtureWithPool(t, nil, nil, maxConns)
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"StaticGroup", "engineering", staticSpec("Engineering")})
	plan := f.planOf(bundle)
	body := applyBody(bundle, plan)
	planBody, _ := json.Marshal(bundle)
	tokens := make([]apitoken.Minted, applies)
	for i := range tokens {
		tokens[i] = f.mint(f.owner, apitoken.FleetConfigApply)
	}
	start := make(chan struct{})
	results := make(chan *httptest.ResponseRecorder, applies)
	planned := make(chan *httptest.ResponseRecorder, 1)
	for i := range tokens {
		go func(i int) {
			<-start
			results <- f.serve("apply", tokens[i].Secret, "pool-key-0000000"+strconv.Itoa(i), body)
		}(i)
	}
	go func() {
		<-start
		planned <- f.serve("plan", f.plan.Secret, "", planBody)
	}()
	close(start)
	deadline := time.After(45 * time.Second)
	succeeded := 0
	for range applies {
		select {
		case response := <-results:
			var failure struct {
				Error string `json:"error"`
			}
			switch {
			case response.Code == 200:
				succeeded++
			case response.Code == 409 && json.Unmarshal(response.Body.Bytes(), &failure) == nil && (failure.Error == "apply-conflict" || failure.Error == "stale-plan"):
			default:
				t.Fatalf("concurrent apply=%d %s", response.Code, response.Body.String())
			}
		case <-deadline:
			t.Fatal("concurrent applies did not complete: the pool was exhausted")
		}
	}
	select {
	case response := <-planned:
		if response.Code != 200 {
			t.Fatalf("plan beside concurrent applies=%d %s", response.Code, response.Body.String())
		}
	case <-deadline:
		t.Fatal("another route was starved by concurrent applies")
	}
	var receipts int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM fleet_config_apply_receipts`).Scan(&receipts); err != nil || succeeded != 1 || receipts != 1 {
		t.Fatalf("succeeded=%d receipts=%d %v", succeeded, receipts, err)
	}
}

// Minor 3: a serialisation abort inside publication is a retryable conflict.
func TestFleetConfigApplyHTTPReportsPublishSerialisationAsRetryableConflict(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	f.endpoint()
	bundle := f.bundle(fleetconfig.Scope{Mode: "complete"}, applyResource{"Brewfile", "fleet-tools", map[string]any{"name": "Fleet tools", "entries": []any{map[string]any{"kind": "brew", "value": "git"}}, "authoritative": false}})
	plan := f.planOf(bundle)
	before := f.witness("")
	holder, err := f.h.AdminPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(f.ctx) }()
	// A concurrent policy writer holds the head row while the apply snapshots.
	if _, err = holder.Exec(f.ctx, `UPDATE policy_state SET current_baseline_revision=current_baseline_revision WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.serve("apply", f.apply.Secret, "publish-conflict-1", applyBody(bundle, plan)) }()
	waitUntil := time.Now().Add(20 * time.Second)
	for {
		var waiting int
		if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type='Lock' AND query LIKE '%policy_state%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(waitUntil) {
			t.Fatal("apply never waited on the policy head")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	response := <-done
	var failure struct {
		Error     string `json:"error"`
		Retryable bool   `json:"retryable"`
	}
	if response.Code != 409 || json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Error != "apply-conflict" || !failure.Retryable {
		t.Fatalf("publish conflict=%d %s", response.Code, response.Body.String())
	}
	if after := f.witness(""); after != before {
		t.Fatal("conflicted publication left state")
	}
	if response = f.post("apply", f.apply.Secret, "publish-conflict-2", applyBody(bundle, f.planOf(bundle)), nil); response.Code != 200 {
		t.Fatalf("retry=%d %s", response.Code, response.Body.String())
	}
}
