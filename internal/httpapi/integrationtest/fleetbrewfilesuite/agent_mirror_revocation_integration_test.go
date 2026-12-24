package fleetbrewfilesuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
)

func TestRevokingAnAgentEndsOnlyItsMirrorCredentials(t *testing.T) {
	t.Parallel()
	kit := newAgentKit(t, parityRoutes)
	const issue = "/api/v1/homebrew-mirror-materialiser-credentials"
	credential := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var body struct{ BearerToken string }
		if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.BearerToken == "" {
			t.Fatalf("issue materialiser credential: HTTP %d", w.Code)
		}
		return body.BearerToken
	}
	issueAs := func(secret string) string {
		t.Helper()
		return credential(kit.bearer(secret, http.MethodPost, issue, "{}", ""))
	}
	pins := func(label, token string, want int) {
		t.Helper()
		w := kit.bearer(token, http.MethodPost, mirrormaterialization.MirrorPinsPath, `{"mirrorBaseUrl":"https://mirror.example.test/"}`, "")
		if w.Code != want {
			t.Errorf("%s read pins: HTTP %d, want %d", label, w.Code, want)
		}
	}
	first, second := issueAs(kit.grant.Secret), issueAs(kit.grant.Secret)
	sibling := issueAs(kit.mint(kit.owner).Secret)
	human := credential(kit.console(http.MethodPost, issue, "{}", ""))
	pins("first", first, http.StatusOK)
	pins("second", second, http.StatusOK)
	kit.revoke()
	if w := kit.bearer(kit.grant.Secret, http.MethodPost, issue, "{}", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("revoked agent issued a credential: HTTP %d", w.Code)
	}
	pins("first after revocation", first, http.StatusUnauthorized)
	pins("second after revocation", second, http.StatusUnauthorized)
	pins("another agent of the same Owner", sibling, http.StatusOK)
	pins("Owner session", human, http.StatusOK)
}
