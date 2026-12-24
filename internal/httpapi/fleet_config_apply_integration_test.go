package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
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
	composeWith func(oidcSessionAuthority bool, configure func(*RouterConfig)) http.Handler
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
	f.composeWith = func(oidcSessionAuthority bool, configure func(*RouterConfig)) http.Handler {
		t.Helper()
		config := RouterConfig{
			ReleaseVersion:       "fleet-apply-test",
			Ready:                fleetHTTPReady{},
			OIDCSessionAuthority: oidcSessionAuthority,
			FleetConfig:          &FleetConfigRoutesConfig{Tokens: f.tokens, Service: read, Sessions: ownerWaveTwoSessionsStub{session: f.owner}, ExpectedOrigin: "https://console.example.test"},
			FleetConfigApply:     &FleetConfigApplyRoutesConfig{Service: applyService},
		}
		if configure != nil {
			configure(&config)
		}
		router, err := NewRouter(config)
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
