package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestBrewPublicProxyPublicationAndDelivery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startQ1SchemaHarness(t)
	id, token := q1SeedAgent(ctx, t, h, "active")
	admin, _ := seedOwnerEnrollmentSession(ctx, t, h, "admin")
	bindPushStatusBrowser(ctx, t, h, admin)
	pool := h.ApplicationPool()
	service := brewconfiguration.NewService(pool)
	router := chi.NewRouter()
	if err := httpapi.MountOwnerBrewConfigurationRoutes(router, httpapi.OwnerBrewConfigurationRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountAgentBrewConfigurationRoutes(router, httpapi.AgentBrewConfigurationRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(pool), Resolver: service, Reporter: service}); err != nil {
		t.Fatal(err)
	}
	const owner = "/api/v1/brew-configuration"
	const agent = "/agent/v1/brew-configuration/effective"
	console := func(path, body string, want int) []byte {
		t.Helper()
		method := http.MethodGet
		if body != "" {
			method = http.MethodPost
		}
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		addOnboardingBrowserCredentials(r)
		r.Header.Set("Origin", ownerEnrollmentTestOrigin)
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s status=%d, want %d", method, path, w.Code, want)
		}
		return w.Body.Bytes()
	}
	fetch := func(authenticated bool, want int) []byte {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, agent, nil)
		if authenticated {
			r.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("GET agent status=%d, want %d", w.Code, want)
		}
		return w.Body.Bytes()
	}
	// Generate public-shaped addresses solely for byte comparisons. No network calls.
	address := func(last int) string { return fmt.Sprintf("11.20.30.%d", last) }
	proxy := fmt.Sprintf(`{"https_proxy":"https://%s:443","http_proxy":"http://[2400:123::1]:8080","all_proxy":"socks5h://%s:1080","no_proxy":"%s,2400:123::2"}`, address(1), address(2), address(3))
	const plain = `{"targetGroup":null,"settings":[]}`
	withProxy := `{"targetGroup":null,"settings":[],"proxy":` + proxy + `}`
	publish := func(body, version string) []byte {
		t.Helper()
		var created struct{ Document json.RawMessage }
		if err := json.Unmarshal(console(owner, body, 201), &created); err != nil {
			t.Fatal(err)
		}
		raw := fetch(true, 200)
		if !bytes.Equal(raw, created.Document) || !bytes.Contains(raw, []byte(version)) {
			t.Fatal("delivery differs from publication or has wrong version")
		}
		return raw
	}
	raw := publish(withProxy, protocol.BrewConfigurationV3HashRevision)
	fetch(false, 401)
	doc, err := protocol.DecodeBrewConfigurationV3(raw)
	if err != nil || string(raw) != fmt.Sprintf(`{"hashRevision":"brewmdm.brew-configuration/v3","revision":%d,"issuedAt":"%s","settings":[],"proxy":%s}`, doc.Revision, doc.IssuedAt, proxy) {
		t.Fatal("non-canonical v3 delivery")
	}
	if !bytes.Contains(console(owner, "", 200), raw) {
		t.Fatal("history lost proxy")
	}
	q1RequireRawStatus(t, router, token, "/agent/v1/brew-configuration/acknowledgements", fmt.Appendf(nil, `{"revision":%d,"digest":"%x"}`, doc.Revision, sha256.Sum256(raw)), 204)
	checkState := func(intended, effective []byte, drift bool) {
		t.Helper()
		var result struct {
			Items []struct {
				EndpointID           string
				Intended, Effective  json.RawMessage
				Drifted              bool
				AcknowledgedRevision uint64
			}
		}
		if err := json.Unmarshal(console(owner+"/effective", "", 200), &result); err != nil {
			t.Fatal(err)
		}
		for _, s := range result.Items {
			if s.EndpointID == id && s.AcknowledgedRevision == doc.Revision && bytes.Equal(s.Intended, intended) && bytes.Equal(s.Effective, effective) && s.Drifted == drift {
				return
			}
		}
		t.Fatal("incorrect intended, acknowledged, effective or drift state")
	}
	checkState(raw, []byte("null"), true)
	different := bytes.Replace(raw, []byte(address(1)), []byte(address(4)), 1)
	q1RequireRawStatus(t, router, token, agent, different, 204)
	checkState(raw, different, true)
	q1RequireRawStatus(t, router, token, agent, raw, 204)
	checkState(raw, raw, false)
	for _, invalid := range []string{"[fc00::1]", "example.test", "user@" + address(1), "192.0.2.1", "[2001:db8::1]"} {
		console(owner, strings.Replace(withProxy, address(1), invalid, 1), 400)
		q1RequireRawStatus(t, router, token, agent, bytes.Replace(raw, []byte(address(1)), []byte(invalid), 1), 400)
	}
	for _, invalid := range []string{`null`, `{}`, `{"http_proxy":null,"no_proxy":""}`, `{"no_proxy":"*"}`, `{"no_proxy":"::1","no_proxy":""}`, `{"no_proxy":"","other":""}`} {
		console(owner, strings.Replace(withProxy, proxy, invalid, 1), 400)
	}
	checkState(raw, raw, false)
	changed := publish(strings.Replace(withProxy, address(1), address(4), 1), protocol.BrewConfigurationV3HashRevision)
	checkState(changed, raw, true)
	legacy := publish(plain, protocol.BrewConfigurationV1HashRevision)
	if _, err := protocol.DecodeBrewConfigurationV1(legacy); err != nil {
		t.Fatal(err)
	}
	q1RequireRawStatus(t, router, token, agent, legacy, 204)
	checkState(legacy, legacy, false)
	const attest = `[{"name":"HOMEBREW_VERIFY_ATTESTATIONS","value":true}]`
	publish(strings.Replace(withProxy, "[]", attest, 1), protocol.BrewConfigurationV3HashRevision)
	v2 := publish(strings.Replace(plain, "[]", attest, 1), protocol.BrewConfigurationV2HashRevision)
	if _, err := protocol.DecodeBrewConfigurationV2(v2); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, admin.UserID); err != nil {
		t.Fatal(err)
	}
	console(owner, "", 200)
	console(owner, withProxy, 403)
	if !bytes.Equal(fetch(true, 200), v2) {
		t.Fatal("read-only user changed the configuration")
	}
}
