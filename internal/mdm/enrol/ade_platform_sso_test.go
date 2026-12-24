package enrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"go/ast"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
)

type recordingPlatformSSOAuthenticator struct {
	mu       sync.Mutex
	attempts []uuid.UUID
}

func (a *recordingPlatformSSOAuthenticator) StartPlatformSSO(_ context.Context, w http.ResponseWriter, attempt uuid.UUID) {
	a.mu.Lock()
	a.attempts = append(a.attempts, attempt)
	a.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

const platformSSOMinimumProfile = "SYNTHETIC-MINIMUM-MACOS"

func platformSSOUnitPolicy() PlatformSSOPolicy {
	return PlatformSSOPolicy{Profiles: []string{platformSSOMinimumProfile}, ProfileURL: "https://sso.example.invalid/psso.mobileconfig", ManifestURL: "https://sso.example.invalid/app.plist"}
}

func TestADEPlatformSSOInactiveGateAdmission(t *testing.T) {
	var gate *ADEPlatformSSO
	var claims machineinfo.VerifiedClaims

	w := httptest.NewRecorder()
	if admission, admitted, _ := gate.admit(w, httptest.NewRequest(http.MethodPost, "/mdm/v1/ade/enroll", nil), claims); !admitted || admission != (platformSSOAdmission{}) {
		t.Fatal("ordinary enrolment must pass an inactive gate without an SSO admission")
	}
	for _, value := range []string{"", "Bearer synthetic"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/mdm/v1/ade/enroll", nil)
		r.Header.Set("Authorization", value)
		if _, admitted, _ := gate.admit(w, r, claims); admitted || w.Code != http.StatusUnauthorized || w.Body.Len() != 0 {
			t.Fatalf("inactive gate: admitted=%t, status=%d, body length=%d; want bare 401", admitted, w.Code, w.Body.Len())
		}
	}
}

// The requirement composes only with a policy Apple's schema accepts and this
// server can bind, on the SAME pool, preparation and verifier as the handler,
// with its AuthURL on the enrolment profile's server host.
func TestADEPlatformSSOConstruction(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	authenticator := &recordingPlatformSSOAuthenticator{}
	cert, _ := certificateAuthority(t, time.Now(), time.Now().Add(time.Hour))
	for name, mutate := range map[string]func(*PlatformSSOPolicy){
		"no profiles":             func(p *PlatformSSOPolicy) { p.Profiles = nil },
		"duplicate profile":       func(p *PlatformSSOPolicy) { p.Profiles = []string{"a", "a"} },
		"blank profile":           func(p *PlatformSSOPolicy) { p.Profiles = []string{"has space"} },
		"http profile URL":        func(p *PlatformSSOPolicy) { p.ProfileURL = "http://sso.example.invalid/p.mobileconfig" },
		"no manifest URL":         func(p *PlatformSSOPolicy) { p.ManifestURL = "" },
		"manifest credentials":    func(p *PlatformSSOPolicy) { p.ManifestURL = "https://user:secret@sso.example.invalid/app.plist" },
		"manifest fragment":       func(p *PlatformSSOPolicy) { p.ManifestURL = "https://sso.example.invalid/app.plist#x" },
		"non-canonical URL":       func(p *PlatformSSOPolicy) { p.ProfileURL = "https://sso.example.invalid/a b" },
		"relative URL":            func(p *PlatformSSOPolicy) { p.ProfileURL = "/psso.mobileconfig" },
		"revocation without pins": func(p *PlatformSSOPolicy) { p.PinningRevocationCheckRequired = true },
		"pinning cert not DER":    func(p *PlatformSSOPolicy) { p.PinningCerts = [][]byte{[]byte("not a certificate")} },
		"too many pinning certs":  func(p *PlatformSSOPolicy) { p.PinningCerts = make([][]byte, platformSSOLimits.PinCertificates+1) },
		"oversized reference": func(p *PlatformSSOPolicy) {
			p.ManifestURL = "https://sso.example.invalid/" + strings.Repeat("a", platformSSOLimits.URLBytes)
		},
	} {
		policy := platformSSOUnitPolicy()
		mutate(&policy)
		if g, err := NewADEPlatformSSO(f.pool, f.prep, f.verifier, policy, "device.example.invalid", authenticator); err == nil || g != nil {
			t.Fatalf("%s: policy admitted", name)
		}
	}
	var typedNil *recordingPlatformSSOAuthenticator
	for name, build := range map[string]func() (*ADEPlatformSSO, error){
		"nil pool": func() (*ADEPlatformSSO, error) {
			return NewADEPlatformSSO(nil, f.prep, f.verifier, platformSSOUnitPolicy(), "device.example.invalid", authenticator)
		},
		"nil preparation": func() (*ADEPlatformSSO, error) {
			return NewADEPlatformSSO(f.pool, nil, f.verifier, platformSSOUnitPolicy(), "device.example.invalid", authenticator)
		},
		"nil verifier": func() (*ADEPlatformSSO, error) {
			return NewADEPlatformSSO(f.pool, f.prep, nil, platformSSOUnitPolicy(), "device.example.invalid", authenticator)
		},
		"nil authenticator": func() (*ADEPlatformSSO, error) {
			return NewADEPlatformSSO(f.pool, f.prep, f.verifier, platformSSOUnitPolicy(), "device.example.invalid", nil)
		},
		"typed nil": func() (*ADEPlatformSSO, error) {
			return NewADEPlatformSSO(f.pool, f.prep, f.verifier, platformSSOUnitPolicy(), "device.example.invalid", typedNil)
		},
		"empty auth host": func() (*ADEPlatformSSO, error) {
			return NewADEPlatformSSO(f.pool, f.prep, f.verifier, platformSSOUnitPolicy(), "", authenticator)
		},
		"auth host with path": func() (*ADEPlatformSSO, error) {
			return NewADEPlatformSSO(f.pool, f.prep, f.verifier, platformSSOUnitPolicy(), "device.example.invalid/x", authenticator)
		},
	} {
		if g, err := build(); err == nil || g != nil {
			t.Fatalf("%s admitted", name)
		}
	}
	pinned := platformSSOUnitPolicy()
	pinned.PinningCerts, pinned.PinningRevocationCheckRequired = [][]byte{cert.Raw}, true
	g, err := NewADEPlatformSSO(f.pool, f.prep, f.verifier, pinned, "device.example.invalid", authenticator)
	if err != nil || g == nil {
		t.Fatalf("pinned policy refused: %v", err)
	}
	// Apple's Package dictionary carries the pins as base64 DER and the
	// revocation flag only beside them.
	body, err := json.Marshal(g.required("https://device.example.invalid" + PlatformSSOAuthenticatePath + "x"))
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Details struct {
			Package map[string]json.RawMessage `json:"Package"`
		} `json:"details"`
	}
	var pins [][]byte
	if json.Unmarshal(body, &decoded) != nil || len(decoded.Details.Package) != 3 || json.Unmarshal(decoded.Details.Package["PinningCerts"], &pins) != nil ||
		len(pins) != 1 || !bytes.Equal(pins[0], cert.Raw) || string(decoded.Details.Package["PinningRevocationCheckRequired"]) != "true" {
		t.Fatalf("pinned Package %s", body)
	}

	// The ADE handler refuses a requirement composed on another verifier, a
	// copied requirement, or an AuthURL host other than the server host.
	core, err := adebridge.NewBridgeCore(f.prep, f.verifier)
	if err != nil {
		t.Fatal(err)
	}
	minimum, err := NewADEMinimumOS(f.pool, f.prep, f.verifier, "27.0")
	if err != nil {
		t.Fatal(err)
	}
	profile, signer := issuerTestConfig(t)
	valid := ADEHTTPConfig{Pool: f.pool, Core: core, Preparation: f.prep, Verifier: f.verifier, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: profile, Signer: signer, Minimum: minimum}
	if handler, err := NewADEHTTPHandler(valid); err != nil || handler == nil {
		t.Fatalf("handler without the requirement refused: %v", err)
	}
	same, err := NewADEPlatformSSO(f.pool, f.prep, f.verifier, platformSSOUnitPolicy(), profile.ServerURL.Host, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	valid.PlatformSSO = same
	if handler, err := NewADEHTTPHandler(valid); err != nil || handler == nil {
		t.Fatalf("handler with the requirement refused: %v", err)
	}
	other, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := NewADEPlatformSSO(f.pool, f.prep, other, platformSSOUnitPolicy(), profile.ServerURL.Host, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := NewADEPlatformSSO(f.pool, f.prep, f.verifier, platformSSOUnitPolicy(), "elsewhere.example.invalid", authenticator)
	if err != nil {
		t.Fatal(err)
	}
	copied := *same
	for name, g := range map[string]*ADEPlatformSSO{"foreign verifier": foreign, "other host": elsewhere, "copied": &copied} {
		c := valid
		c.PlatformSSO = g
		if handler, err := NewADEHTTPHandler(c); err == nil || handler != nil {
			t.Fatalf("%s requirement admitted the ADE handler", name)
		}
	}
}

// Every reference and selector the device is sent is in the digest a start
// and a continuation are bound to.
func TestADEPlatformSSOPolicyDigestCoversEveryReference(t *testing.T) {
	cert, _ := certificateAuthority(t, time.Now(), time.Now().Add(time.Hour))
	base := platformSSOUnitPolicy()
	base.Profiles = []string{"a", "b"}
	base.PinningCerts = [][]byte{cert.Raw}
	digest := func(p PlatformSSOPolicy, host string) [sha256.Size]byte {
		t.Helper()
		copied, _, err := validPlatformSSOPolicy(p, false)
		if err != nil {
			t.Fatal(err)
		}
		return platformSSOPolicyDigest(copied, host)
	}
	want := digest(base, "device.example.invalid")
	reordered := base
	reordered.Profiles = []string{"b", "a"}
	if digest(reordered, "device.example.invalid") != want {
		t.Fatal("the selector's order changed the digest")
	}
	other, _ := certificateAuthority(t, time.Now(), time.Now().Add(time.Hour))
	for name, p := range map[string]PlatformSSOPolicy{
		"profiles":    {Profiles: []string{"a"}, ProfileURL: base.ProfileURL, ManifestURL: base.ManifestURL, PinningCerts: base.PinningCerts},
		"profile URL": {Profiles: base.Profiles, ProfileURL: base.ProfileURL + "2", ManifestURL: base.ManifestURL, PinningCerts: base.PinningCerts},
		"manifest":    {Profiles: base.Profiles, ProfileURL: base.ProfileURL, ManifestURL: base.ManifestURL + "2", PinningCerts: base.PinningCerts},
		"provider":    {Profiles: base.Profiles, ProfileURL: base.ProfileURL, ManifestURL: base.ManifestURL, Provider: "different-tenant", PinningCerts: base.PinningCerts},
		"pins":        {Profiles: base.Profiles, ProfileURL: base.ProfileURL, ManifestURL: base.ManifestURL, PinningCerts: [][]byte{other.Raw}},
		"revocation":  {Profiles: base.Profiles, ProfileURL: base.ProfileURL, ManifestURL: base.ManifestURL, PinningCerts: base.PinningCerts, PinningRevocationCheckRequired: true},
	} {
		if digest(p, "device.example.invalid") == want {
			t.Fatalf("changing %s kept the digest", name)
		}
	}
	if digest(base, "other.example.invalid") == want {
		t.Fatal("changing the AuthURL host kept the digest")
	}
}

// The challenge lifecycle against PostgreSQL: one start per issued reference,
// one continuation per started attempt, one redemption per continuation, even
// when redemptions race, and a fresh challenge retires the previous one.
func TestADEPlatformSSOChallengeLifecycle(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	authenticator := &recordingPlatformSSOAuthenticator{}
	g, err := NewADEPlatformSSO(f.pool, f.prep, f.verifier, platformSSOUnitPolicy(), "device.example.invalid", authenticator)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 60*time.Second)
	defer cancel()
	const udid = "SYNTHETIC-UDID"
	// The browser: the binding cookie the last admitted start set.
	var binding []*http.Cookie
	start := func(t *testing.T, method, target string) int {
		t.Helper()
		w := httptest.NewRecorder()
		g.AuthenticationStartHandler().ServeHTTP(w, httptest.NewRequestWithContext(ctx, method, target, nil))
		if w.Header().Get("Cache-Control") != "no-store" || w.Body.Len() != 0 {
			t.Fatalf("start response headers=%v body=%q", w.Header(), w.Body)
		}
		if cookies := w.Result().Cookies(); len(cookies) != 0 {
			binding = cookies
		}
		return w.Code
	}
	complete := func(t *testing.T, attempt uuid.UUID) (int, string) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
		for _, c := range binding {
			r.AddCookie(c)
		}
		g.CompletePlatformSSO(w, r, attempt)
		if w.Code != http.StatusPermanentRedirect {
			return w.Code, ""
		}
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil || location.Scheme != "apple-remotemanagement-user-login" || location.Host != "authentication-results" {
			t.Fatalf("callback %q", w.Header().Get("Location"))
		}
		return w.Code, location.Query().Get("access-token")
	}

	first, err := g.issue(ctx, "server", adeMinimumMacSerial, udid, platformSSOMinimumProfile)
	if err != nil {
		t.Fatal(err)
	}
	// Only GET of exactly the issued path starts it.
	for name, target := range map[string]string{
		"query":        PlatformSSOAuthenticatePath + first + "?x=1",
		"short":        PlatformSSOAuthenticatePath + first[1:],
		"other prefix": "/mdm/v1/ade/psso/" + first,
		"padded":       PlatformSSOAuthenticatePath + first + "=",
	} {
		if code := start(t, http.MethodGet, target); code != http.StatusForbidden {
			t.Fatalf("%s: start status=%d", name, code)
		}
	}
	if code := start(t, http.MethodPost, PlatformSSOAuthenticatePath+first); code != http.StatusForbidden || len(authenticator.attempts) != 0 {
		t.Fatalf("POST start status=%d attempts=%d", code, len(authenticator.attempts))
	}
	// A fresh challenge for the same device retires the first reference.
	second, err := g.issue(ctx, "server", adeMinimumMacSerial, udid, platformSSOMinimumProfile)
	if err != nil {
		t.Fatal(err)
	}
	if code := start(t, http.MethodGet, PlatformSSOAuthenticatePath+first); code != http.StatusForbidden {
		t.Fatalf("superseded start status=%d", code)
	}
	if code := start(t, http.MethodGet, PlatformSSOAuthenticatePath+second); code != http.StatusOK || len(authenticator.attempts) != 1 {
		t.Fatalf("start status=%d attempts=%d", code, len(authenticator.attempts))
	}
	if code := start(t, http.MethodGet, PlatformSSOAuthenticatePath+second); code != http.StatusForbidden || len(authenticator.attempts) != 1 {
		t.Fatalf("replayed start status=%d attempts=%d", code, len(authenticator.attempts))
	}
	if code, _ := complete(t, uuid.New()); code != http.StatusForbidden {
		t.Fatalf("unknown attempt completed: %d", code)
	}
	code, continuation := complete(t, authenticator.attempts[0])
	if code != http.StatusPermanentRedirect || continuation == "" {
		t.Fatalf("completion status=%d", code)
	}
	if code, _ := complete(t, authenticator.attempts[0]); code != http.StatusForbidden {
		t.Fatalf("second completion status=%d", code)
	}
	token, ok := platformSSOSecret(continuation)
	if !ok {
		t.Fatalf("continuation %q is not the minted shape", continuation)
	}
	redeem := func(serial, udid, profile string) (bool, error) {
		return redeemPlatformSSOContinuation(ctx, f.pool, "server", profile, platformSSOContinuation{digest: sha256.Sum256(token), policy: g.digest, serial: serial, udid: udid})
	}
	// Bound to the device and profile it was minted for.
	for name, in := range map[string][3]string{
		"serial":  {"OTHERSERIAL", udid, platformSSOMinimumProfile},
		"udid":    {adeMinimumMacSerial, "OTHER-UDID", platformSSOMinimumProfile},
		"profile": {adeMinimumMacSerial, udid, "SYNTHETIC-MINIMUM-IOS"},
	} {
		if redeemed, err := redeem(in[0], in[1], in[2]); err != nil || redeemed {
			t.Fatalf("%s mismatch redeemed=%v err=%v", name, redeemed, err)
		}
	}
	// Racing redemptions: exactly one wins.
	var wins sync.WaitGroup
	results := make(chan bool, 8)
	for range 8 {
		wins.Add(1)
		go func() {
			defer wins.Done()
			redeemed, err := redeem(adeMinimumMacSerial, udid, platformSSOMinimumProfile)
			if err != nil {
				t.Error(err)
			}
			results <- redeemed
		}()
	}
	wins.Wait()
	close(results)
	won := 0
	for redeemed := range results {
		if redeemed {
			won++
		}
	}
	if won != 1 {
		t.Fatalf("%d concurrent redemptions succeeded, want exactly one", won)
	}
	if live, err := g.outstanding(ctx, "server", adeMinimumMacSerial); err != nil || live {
		t.Fatalf("redeemed challenge still outstanding=%v err=%v", live, err)
	}
}

// The requirement runs in ServeHTTP after the macOS floor and before any push
// input or issue, its refusal ends the request, and the issuer is handed what
// it admitted before Issue runs.
func TestADEMachineInfoHandlerRunsPlatformSSOAfterTheFloor(t *testing.T) {
	serve, issue := adeMachineInfoMethods(t)
	var order []string
	inspectADEMachineInfoPath(serve, issue, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			// issuer.platformSSO = admission
			if len(n.Lhs) == 1 && len(n.Rhs) == 1 {
				if sel, ok := n.Lhs[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "platformSSO" {
					if id, ok := n.Rhs[0].(*ast.Ident); ok && id.Name == "admission" {
						order = append(order, "bind")
					}
				}
			}
		case *ast.IfStmt:
			if u, ok := n.Cond.(*ast.UnaryExpr); ok && u.Op == token.NOT {
				if id, ok := u.X.(*ast.Ident); ok && id.Name == "admitted" && len(n.Body.List) == 1 {
					if _, ok := n.Body.List[0].(*ast.ReturnStmt); ok {
						order = append(order, "refusal-ends")
					}
				}
			}
		case *ast.CallExpr:
			name := ""
			switch fun := n.Fun.(type) {
			case *ast.SelectorExpr:
				name = fun.Sel.Name
				if name == "issue" {
					if len(n.Args) < 4 {
						t.Fatal("direct enrolment does not pass an admission to issuance")
					}
					if id, ok := n.Args[3].(*ast.Ident); !ok || id.Name != "admission" {
						t.Fatal("direct enrolment does not pass the Platform SSO decision to issuance")
					}
				}
				if name == "admit" {
					switch receiver := fun.X.(type) {
					case *ast.SelectorExpr:
						name = receiver.Sel.Name + ".admit"
					case *ast.Ident:
						name = receiver.Name + ".admit"
					}
				}
			case *ast.Ident:
				name = fun.Name
			}
			switch name {
			case "Verify", "Minimum.admit", "PlatformSSOSource", "gate.admit", "issue", "PrepareADEPushInputs", "prepareCurrentADEPushInputs", "NewADEIssuer", "Issue":
				order = append(order, name)
			}
		}
		return true
	})
	if strings.Join(order, ",") != "Verify,Minimum.admit,refusal-ends,PlatformSSOSource,gate.admit,refusal-ends,issue,prepareCurrentADEPushInputs,NewADEIssuer,bind,Issue" {
		t.Fatalf("ADE MachineInfo handler order %v", order)
	}
}
