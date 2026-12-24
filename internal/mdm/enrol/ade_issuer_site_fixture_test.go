//go:build brewmdm_ade_fixture

// Synthetic MachineInfo comes from tools/adefixture, verified through machineinfo.NewFixtureVerifier.
// Run with -tags=http2legacy,brewmdm_ade_fixture; the gate compiles this file but does not run its tests.
package enrol

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"bytes"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

// issuerQueryHook is a pgx query tracer that runs one function the first time
// a query containing match starts (arm) or ends (armAfter), then disarms
// itself. It adds no behaviour of its own: it only lets a test act at an exact
// point, such as moving the verifier clock.
type issuerQueryHook struct {
	mu      sync.Mutex
	match   string
	fire    func()
	after   bool
	pending bool
}

func (h *issuerQueryHook) arm(match string, fire func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.match, h.fire, h.after, h.pending = match, fire, false, false
}

// armAfter runs fire once the first query containing match has finished,
// before the issuer sends its next statement.
func (h *issuerQueryHook) armAfter(match string, fire func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.match, h.fire, h.after, h.pending = match, fire, true, false
}

func (h *issuerQueryHook) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	h.mu.Lock()
	fire := h.fire
	switch {
	case fire == nil || h.pending || !strings.Contains(data.SQL, h.match):
		fire = nil
	case h.after:
		h.pending, fire = true, nil
	default:
		h.match, h.fire = "", nil
	}
	h.mu.Unlock()
	if fire != nil {
		fire()
	}
	return ctx
}

func (h *issuerQueryHook) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
	h.mu.Lock()
	fire := h.fire
	if h.pending {
		h.match, h.fire, h.after, h.pending = "", nil, false, false
	} else {
		fire = nil
	}
	h.mu.Unlock()
	if fire != nil {
		fire()
	}
}

// The shared bridge rechecks the retained MachineInfo claims at four sites. The
// first reservation recheck and the final commit recheck are witnessed by
// TestADEEnrolFixtureMachineInfoRefusalTelemetry. These two sit between a
// fixed set of held-resource queries: the second BeginReservation recheck
// after the relation probe, and the RecordReservation recheck after the issuance
// reservation. Each case moves only the verifier clock, at the query just
// before its site, so every earlier recheck passes and exactly that site
// refuses. The closed cause must then reach the span, the counter and the log.
func TestADEEnrolFixtureMachineInfoRefusalAtIntermediateRechecks(t *testing.T) {
	const clock = "BREWMDM_ADE_FIXTURE_VERIFY_AT"
	t.Setenv(clock, "")
	f := newIssuerFixture(t)
	minimum, err := NewADEMinimumOS(f.pool, f.prep, f.v, "27.0")
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(issuerPublic(t, "refusal-valid-leaf.der"))
	if err != nil {
		t.Fatal(err)
	}
	expired := leaf.NotAfter.Add(time.Second).Format(time.RFC3339)
	for _, tc := range []struct {
		name, query, refusal string
	}{
		// BeginReservation, after beginPendingReservation and the relation probe.
		{"second reservation recheck", "SELECT 1 FROM mdm_ade_profile_provenance LIMIT 0", "bridge-reserve/machineinfo-chain"},
		// RecordReservation, after the reserved profile is locked and the
		// issuance rights are stored, but before the transaction can commit.
		{"record reservation recheck", "INSERT INTO mdm_issued_profile_rights", "issuance-reserve/machineinfo-chain"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(clock, "")
			h, err := NewADEHTTPHandler(ADEHTTPConfig{Pool: f.pool, Core: f.core, Preparation: f.prep, Verifier: f.v, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: f.config, Signer: f.signer, Minimum: minimum})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			ctx, signals := obstest.CaptureDeviceSignals(ctx, t)
			fired := false
			f.queries.armAfter(tc.query, func() { fired = true; t.Setenv(clock, expired) })
			defer f.queries.arm("", nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/mdm/v1/ade/enroll", bytes.NewReader(issuerPublic(t, "valid.cms"))))
			if !fired {
				t.Fatalf("the query before the site never ran: %q", tc.query)
			}
			if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" || len(w.Header()) != 1 {
				t.Fatalf("public response changed: status=%d body length=%d", w.Code, w.Body.Len())
			}
			signals.RequireRefusals(t, "ade-enrol", tc.refusal)
			signals.AssertPrivate(t, []byte("SERIAL"), []byte("private-refusal-udid"), []byte("private-refusal-leaf"), []byte("MachineInfo refused"), []byte("ADE bridge authority unavailable"))
		})
	}
	assertNoIssuerRows(t, f)
}
