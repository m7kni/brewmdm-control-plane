package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/packagetaxonomy"
	browserauth "github.com/m7kni/brewmdm-protocol/go/browserauth"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestInventoryReportPopulatesOwnerTaxonomyTagCounts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startLedgerSchemaHarness(t)
	owner, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	// The inventory authority fixture uses an enrolled endpoint, key, consumed challenge and active session.
	device, key, challenge, session := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	agentToken := bytes.Repeat([]byte{0x9d}, 32)
	agentDigest := sha256.Sum256(agentToken)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'inventory endpoint','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, []any{device, owner.UserID}},
		{`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, []any{key, device, []byte("inventory-public-key")}},
		{`INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at) VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge, device, key, []byte("inventory-challenge"), []byte("inventory-body")}},
		{`INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{session, device, key, challenge, agentDigest[:]}},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("seed inventory authority: %v", err)
		}
	}
	sessionToken := bytes.Repeat([]byte{0x31}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x32}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), sessionToken...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrfToken...))
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET token_digest=$1, csrf_digest=$2 WHERE id=$3`, tokenDigest[:], csrfDigest[:], owner.ID); err != nil {
		t.Fatal(err)
	}

	router := chi.NewRouter()
	if err := MountAgentWaveTwoRoutes(router, AgentWaveTwoRoutesConfig{
		Authority: NewAgentSessionAuthorizer(h.ApplicationPool()),
		Inventory: NewAgentInventoryHTTPService(inventory.NewService(h.ApplicationPool(), audit.NewPostgresAppender())),
		Policy:    unavailableWaveTwoPolicy(), Compliance: unavailableWaveTwoCompliance(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := MountPackageTaxonomyRoutes(router, PackageTaxonomyRoutesConfig{
		Sessions: auth.NewStore(h.ApplicationPool()), Reads: packagetaxonomy.NewService(h.ApplicationPool()),
		ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}

	tap, description := "example/tools", "A database client"
	snapshot := protocol.HomebrewInventorySnapshotV2{
		CollectedAt: time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05.000Z"), AgentVersion: "test-agent",
		SourceVersions: protocol.HomebrewInventorySourceVersionsV1{HomebrewVersion: "test-homebrew"},
		Content: protocol.HomebrewInventoryContentV2{
			HashRevision: "brewmdm.homebrew-inventory-content/v2.2",
			Installed: protocol.HomebrewInventoryContentV1{HashRevision: "brewmdm.homebrew-inventory-content/v1.2", SourceFormat: "homebrew-info-json-v2", Formulae: []protocol.HomebrewInventoryFormulaV1{{
				Identity:  protocol.HomebrewInventoryIdentityV1{Kind: protocol.HomebrewInventoryPackageKindV1Formula, Tap: &tap, Token: "query-tool"},
				Installed: []protocol.HomebrewInventoryInstalledVersionV1{{Version: "1", InstalledOnRequest: true}},
			}}},
			Outdated:          protocol.HomebrewInventoryOutdatedProjectionV2{SourceFormat: "homebrew-outdated-json-v2"},
			CatalogueMetadata: []protocol.HomebrewInventoryCatalogueMetadataEntryV2{{Kind: protocol.HomebrewInventoryPackageKindV1Formula, Identity: "example/tools/query-tool", DisplayName: "query-tool", Description: &description, Availability: protocol.HomebrewInventoryCatalogueAvailabilityV2{Platform: "macos", Architecture: "arm64", Status: "no-bottle"}}},
		},
	}
	hash, err := protocol.HashHomebrewInventoryContentV2(snapshot.Content)
	if err != nil {
		t.Fatal(err)
	}
	snapshot.ContentHash = hash
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	body["endpointUpdateVariant"] = "test"
	raw, err = json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/inventory/homebrew/snapshots", bytes.NewReader(raw))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(agentToken))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("inventory response=%d body=%s", response.Code, response.Body.String())
	}
	var receipt struct {
		Status  string `json:"status"`
		Receipt struct {
			BecameCurrent bool `json:"becameCurrent"`
		} `json:"receipt"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.Status != "committed" || !receipt.Receipt.BecameCurrent {
		t.Fatalf("inventory receipt=%s err=%v", response.Body.String(), err)
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/package-taxonomy/tags", nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("tags response=%d body=%s", response.Code, response.Body.String())
	}
	var result struct {
		Items []struct {
			Tag              string
			InstalledDevices uint64
		} `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	for _, item := range result.Items {
		if item.Tag == "databases" && item.InstalledDevices == 1 {
			return
		}
	}
	t.Fatalf("tags after accepted tapped inventory = %s; want databases with one installed device", response.Body.String())
}
