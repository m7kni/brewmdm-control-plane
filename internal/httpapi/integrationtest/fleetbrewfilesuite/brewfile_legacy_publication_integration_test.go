package fleetbrewfilesuite

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Exercise the real browser session, router, Brewfile service, compiler and PG.
// Saved revisions cross the reachable editor's real PUT boundary.
func TestBrewfileLegacyPublicationCutoverHTTP(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	service := brewfile.NewService(f.h.ApplicationPool(), f.policy, audit.NewPostgresAppender())
	credentials := removalBrowserCredentials(f)
	router := chi.NewRouter()
	if err := httpapi.MountBrewfileRoutes(router, &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: endpointTestOrigin}); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := endpointSecretOwnerRequest(method, path, body)
		if method == http.MethodGet {
			r.Header.Del("Content-Type")
		}
		r.Header.Del("Cookie")
		addBrowserSessionCredentials(r, credentials.SessionToken, credentials.CSRFToken)
		if method == http.MethodPost && len(path) >= 9 && path[len(path)-9:] == "/activate" {
			r.Header.Set("Idempotency-Key", uuid.NewString())
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	create := func(name, source string) brewfile.Set {
		t.Helper()
		b, err := service.Create(f.ctx, f.owner, brewfile.CreateInput{Name: name, Source: source, Authoritative: true})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	activate := func(id string, head uint64, want int) {
		t.Helper()
		w := call(http.MethodPost, "/api/v1/brewfiles/"+id+"/activate", fmt.Sprintf(`{"expectedRevision":%d}`, head))
		if w.Code != want {
			t.Fatalf("activate=%d want=%d %s", w.Code, want, w.Body.String())
		}
	}
	revise := func(b brewfile.Set, source string) {
		t.Helper()
		listed := call(http.MethodGet, "/api/v1/brewfiles", "")
		var list struct {
			Items []brewfile.Set `json:"items"`
		}
		if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &list) != nil {
			t.Fatalf("list saved editor=%d %s", listed.Code, listed.Body.String())
		}
		var revision uint64
		for _, item := range list.Items {
			if item.ID == b.ID {
				revision = item.ConfigurationRevision
			}
		}
		body := fmt.Sprintf(`{"name":%q,"source":%q,"authoritative":true,"expectedConfigurationRevision":%d}`, b.Name, source, revision)
		saved := call(http.MethodPut, "/api/v1/brewfiles/"+b.ID, body)
		if saved.Code != http.StatusOK {
			t.Fatalf("saved editor PUT=%d %s", saved.Code, saved.Body.String())
		}
	}
	shared := create("Other declarations", "brew \"jq\"\n")
	activate(shared.ID, 0, http.StatusOK)
	legacy := create("Legacy declarations", "brew \"git\"\nbrew \"jq\"\nbrew \"wget\"\nbrew \"curl\"\n")
	activate(legacy.ID, 1, http.StatusOK)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM brewfile_policy_contributions WHERE brewfile_id=$1`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	// curl is an unattributed signed term, deliberately absent from the reviewed
	// current source. Accepting that source must not silently discard curl.
	reviewedSource := "brew \"git\"\nbrew \"jq\"\nbrew \"wget\"\n"
	revise(legacy, reviewedSource)
	path := "/api/v1/brewfiles/" + legacy.ID + "/publication-adoption"
	review := call(http.MethodGet, path, "")
	if review.Code != http.StatusOK {
		t.Fatalf("review=%d want=200 %s", review.Code, review.Body.String())
	}
	var snapshot struct {
		ConfigurationRevision        uint64 `json:"configurationRevision"`
		SourceDigest                 string `json:"sourceDigest"`
		Source                       string `json:"source"`
		ObservedLegacyPolicyRevision uint64 `json:"observedLegacyPolicyRevision"`
	}
	if err := json.Unmarshal(review.Body.Bytes(), &snapshot); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(reviewedSource))
	if snapshot.ConfigurationRevision != 2 || snapshot.Source != reviewedSource || snapshot.SourceDigest != hex.EncodeToString(digest[:]) || snapshot.ObservedLegacyPolicyRevision != 2 {
		t.Fatalf("review did not bind exact current source: %+v", snapshot)
	}
	body := fmt.Sprintf(`{"expectedConfigurationRevision":%d,"sourceDigest":%q,"observedLegacyPolicyRevision":%d,"reviewed":true}`, snapshot.ConfigurationRevision, snapshot.SourceDigest, snapshot.ObservedLegacyPolicyRevision)
	publicationWitness := func() string {
		return f.witness("policy_") + f.witness("brewfiles") + f.witness("brewfile_policy_contributions")
	}
	before := publicationWitness()
	adopted := call(http.MethodPost, path, body)
	if adopted.Code != http.StatusCreated {
		t.Fatalf("adopt=%d %s", adopted.Code, adopted.Body.String())
	}
	if publicationWitness() != before {
		t.Fatal("adoption changed a draft, historical contribution or signed policy")
	}
	var attested bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT source=$2 AND configuration_revision=2 AND observed_legacy_policy_revision=2 AND reviewed_by_user_id=$3 AND reviewed_session_id=$4 FROM brewfile_legacy_publication_adoptions WHERE brewfile_id=$1`, legacy.ID, []byte(reviewedSource), f.owner.UserID, f.owner.ID).Scan(&attested); err != nil || !attested {
		t.Fatalf("adoption custody=%v err=%v", attested, err)
	}
	// A later source revision removes only the operator-adopted declarations;
	// another Brewfile still retains jq, and the unattributed curl term remains.
	revise(legacy, "brew \"wget\"\n")
	activate(legacy.ID, 2, http.StatusOK)
	var raw []byte
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT canonical_payload FROM policy_baselines WHERE revision=3`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var policy protocol.EffectivePolicyPayloadV2
	if err := json.Unmarshal(raw, &policy); err != nil {
		t.Fatal(err)
	}
	want := []string{"homebrew/core/curl", "homebrew/core/jq", "homebrew/core/wget"}
	if fmt.Sprint(policy.Formulae.Required) != fmt.Sprint(want) {
		t.Fatalf("required=%v want=%v", policy.Formulae.Required, want)
	}
	var truthful bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT c.source=b.source AND c.configuration_revision=b.configuration_revision AND c.policy_revision=b.compiled_policy_revision AND c.policy_revision=3 FROM brewfile_policy_contributions c JOIN brewfiles b ON b.id=c.brewfile_id WHERE b.id=$1`, legacy.ID).Scan(&truthful); err != nil || !truthful {
		t.Fatalf("new actual publication custody=%v err=%v", truthful, err)
	}
	// A newer publication must never resurrect the old adoption if its actual
	// source custody later becomes unavailable.
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM brewfile_policy_contributions WHERE brewfile_id=$1`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	revise(legacy, "brew \"git\"\n")
	activate(legacy.ID, 3, http.StatusConflict)
}
