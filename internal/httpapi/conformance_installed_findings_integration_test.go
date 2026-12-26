package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type conformanceRows struct{ total atomic.Int64 }

func (*conformanceRows) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (c *conformanceRows) TraceQueryEnd(_ context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	c.total.Add(data.CommandTag.RowsAffected())
}

func TestMountedConformanceInstalledFindingsBound(t *testing.T) {
	t.Parallel()
	const pageItems = 2
	const origin = "https://control.example.test"
	ctx := t.Context()
	harness := startLedgerSchemaHarness(t)
	pool := harness.MigrationPool()
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, statement, args...); err != nil {
			t.Fatalf("seed conformance fixture: %v", err)
		}
	}
	owner, reader, role, sessionID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
	exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
		VALUES($1,'Conformance reader',1,$2,now(),$2,now())`, role, owner)
	exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, role, authz.ConformanceRead)
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,'custom',$2,false FROM person`, reader, role)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
		VALUES($1,$2,'general',sha256($3),sha256($4),now(),now()+interval '1 hour',now()+interval '2 hours')`,
		sessionID, reader, []byte(sessionID.String()), []byte(reader.String()))
	testdb.SignIn(ctx, t, pool, sessionID)
	session := auth.Session{ID: sessionID.String(), UserID: reader.String(), Scope: auth.GeneralSession}

	const tap = "homebrew/core"
	tokens := []string{"conformance-alpha", "conformance-beta", "conformance-gamma"}
	forbidden := make([]protocol.EffectivePolicyBundleV2PackageReference, 0, len(tokens))
	for _, token := range tokens {
		forbidden = append(forbidden, protocol.EffectivePolicyBundleV2PackageReference{Kind: "formula", Identity: tap + "/" + token})
	}
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2", Formulae: open, Casks: open, ForbiddenPackages: &forbidden,
	})
	if err != nil {
		t.Fatalf("canonical conformance policy fixture: %v", err)
	}
	digest := sha256.Sum256(canonical)
	exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at)
		SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',now() FROM brewmdm_instance_identity WHERE singleton`,
		make([]byte, 65), make([]byte, 32), make([]byte, 12), make([]byte, 32), make([]byte, 16))
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,1,$2,now(),1,$3,$4)`, uuid.New(), owner, canonical, digest[:])
	exec(`UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)

	device, observation, cleanDevice := uuid.New(), uuid.New(), uuid.New()
	collected := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	evidence := sha256.Sum256([]byte("synthetic conformance inventory"))
	// The clean device also has an inventory head. Assessment must not be inferred from the returned findings.
	for _, pair := range [][2]uuid.UUID{{device, observation}, {cleanDevice, uuid.New()}} {
		id, obs := pair[0], pair[1]
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
			VALUES($1,$2,'test','active',$3,now(),'macos','/opt/homebrew')`, id, "Conformance device "+id.String(), owner)
		exec(`INSERT INTO homebrew_inventory_evidence_descriptors(device_id,evidence_digest,codec,raw_byte_length,created_at)
			VALUES($1,$2,'gzip',1,now())`, id, evidence[:])
		exec(`INSERT INTO homebrew_inventory_observations(device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome)
			VALUES($1,$2,$3,now(),$3,now(),'test','test','fixture',$4,true,'baseline')`, id, obs, collected, evidence[:])
		exec(`INSERT INTO device_homebrew_inventory_heads(device_id,observation_id,history_observation_id,collected_at,content_hash,catalogue_metadata,accepted_at)
			VALUES($1,$2,$2,$3,'fixture','[]'::jsonb,now())`, id, obs, collected)
	}
	install := func(token string) {
		t.Helper()
		exec(`INSERT INTO device_homebrew_inventory_current_packages(device_id,kind,tap_key,token,observation_id,first_observed_at,facts)
			VALUES($1,'formula',$2,$3,$4,$5,'{}'::jsonb)`, device, tap, token, observation, collected)
		exec(`INSERT INTO device_homebrew_inventory_package_changes(device_id,after_observation_id,kind,tap_key,token,change_kind,after_facts)
			VALUES($1,$2,'formula',$3,$4,'added','{}'::jsonb)`, device, observation, tap, token)
	}
	for _, token := range tokens[:pageItems] {
		install(token)
	}

	counter := &conformanceRows{}
	config := harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = counter
	reads, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer reads.Close()
	router := chi.NewRouter()
	if err := MountPolicyTermRoutes(router, &PolicyTermRoutesConfig{
		Sessions: fixedBaselineSessions{session: session}, AgentAuthority: policyTermAgentAuthorityStub{},
		Evidence: policyTermEvidenceStub{}, Activation: policyTermActivationStub{},
		Conformance: conformance.NewService(reads, pageItems), Remediation: ownerOperationServiceStub{},
		Ceilings: versionCeilingsStub{}, CeilingAuthoring: versionCeilingsStub{},
		ExpectedOrigin: origin, ResponseBytes: 1 << 20,
	}); err != nil {
		t.Fatal(err)
	}
	wantDevices := []string{device.String(), cleanDevice.String()}
	slices.Sort(wantDevices)
	readPage := func(t *testing.T) ([]byte, int64) {
		t.Helper()
		counter.total.Store(0)
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/conformance", nil)
		addOwnerWaveTwoCredentials(request)
		request.Header.Set("Origin", origin)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("installed findings GET = %d, want 200: %s", response.Code, response.Body.String())
		}
		return response.Body.Bytes(), counter.total.Load()
	}
	checkPage := func(t *testing.T, wantTruncated bool) {
		t.Helper()
		body, _ := readPage(t)
		var page struct {
			Items             []conformance.InstalledFinding `json:"items"`
			CandidateEvidence []conformance.CandidateReport  `json:"candidateEvidence"`
			AssessedDeviceIDs []string                       `json:"assessedDeviceIds"`
			Truncated         *bool                          `json:"truncated"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			t.Fatalf("decode installed findings page: %v", err)
		}
		slices.Sort(page.AssessedDeviceIDs)
		if len(page.Items) != pageItems || page.Truncated == nil || *page.Truncated != wantTruncated ||
			!slices.Equal(page.AssessedDeviceIDs, wantDevices) || len(page.CandidateEvidence) != 0 {
			t.Fatalf("want %d findings, truncated=%t, assessed devices %v and no candidate evidence: %s",
				pageItems, wantTruncated, wantDevices, body)
		}
		for i, token := range tokens[:pageItems] {
			want := conformance.InstalledFinding{
				DeviceID: device.String(), Kind: "formula", Identity: tap + "/" + token, Tap: new(tap),
				Finding: "forbidden-package", Outcome: conformance.LicenceForbidden,
				ObservationID: observation.String(), CollectedAt: collected, ChangeObservationID: observation.String(),
			}
			if !reflect.DeepEqual(page.Items[i], want) {
				t.Fatalf("finding %d: want %s with unchanged observation evidence: %s", i, want.Identity, body)
			}
		}
	}
	if !t.Run("at_cap", func(t *testing.T) { checkPage(t, false) }) {
		return
	}
	t.Run("unrelated_installations", func(t *testing.T) {
		before, rows := readPage(t)
		// Only the named packages can violate this policy. Extra installations
		// must not cross the database connection to produce the same page.
		for i := range 32 {
			install(fmt.Sprintf("allowed-%d", i))
		}
		after, more := readPage(t)
		if !bytes.Equal(before, after) {
			t.Fatalf("unrelated packages changed the page: %s instead of %s", after, before)
		}
		if more > rows {
			t.Fatalf("unrelated packages grew the conformance read from %d to %d rows", rows, more)
		}
	})
	// Add only one installed finding. Neither assessed inventory heads nor candidate reports change.
	install(tokens[pageItems])
	t.Run("over_cap", func(t *testing.T) { checkPage(t, true) })

	// Homebrew reports homebrew/homebrew-core as homebrew/core, so a baseline
	// stored under the longer name forbids and allows the same packages.
	for i, token := range tokens {
		forbidden[i].Identity = "homebrew/homebrew-core/" + token
	}
	if canonical, err = protocol.CanonicalizeEffectivePolicyPayloadV2(protocol.EffectivePolicyPayloadV2{
		SchemaRevision: "brewmdm.effective-policy/v2", Formulae: open, Casks: open, ForbiddenPackages: &forbidden, AllowedTaps: &[]string{"homebrew/homebrew-core"},
	}); err != nil {
		t.Fatal(err)
	}
	digest = sha256.Sum256(canonical)
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest)
		VALUES($1,2,$2,now(),1,$3,$4)`, uuid.New(), owner, canonical, digest[:])
	t.Run("stored_under_a_long_tap_name", func(t *testing.T) { checkPage(t, true) })
}
