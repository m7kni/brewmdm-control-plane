package enrol

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

type adeRefusalReadError struct{}

func (adeRefusalReadError) Read([]byte) (int, error) {
	return 0, errors.New("private-read-error-marker")
}

// cancelOnRead cancels the request context while the body is read, as a
// device that drops the connection mid-request does.
type cancelOnRead struct{ cancel context.CancelFunc }

func (c cancelOnRead) Read([]byte) (int, error) {
	c.cancel()
	return 0, io.EOF
}

// cancelAfterReadCheck models a connection dropped just after the handler
// checked the context following its body read. Err returns the snapshot from
// before that cancellation; the next observer sees the cancelled context.
type cancelAfterReadCheck struct {
	context.Context
	cancel context.CancelFunc
	read   atomic.Bool
}

func (c *cancelAfterReadCheck) Err() error {
	err := c.Context.Err()
	if c.read.Swap(false) {
		c.cancel()
	}
	return err
}

type armOnEOF struct {
	io.Reader
	armed *atomic.Bool
}

func (r armOnEOF) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err == io.EOF {
		r.armed.Store(true)
	}
	return n, err
}

func adeRefusalHandler(t *testing.T, f adeMinimumFixture) http.Handler {
	t.Helper()
	core, err := adebridge.NewBridgeCore(f.prep, f.verifier)
	if err != nil {
		t.Fatal(err)
	}
	minimum, err := NewADEMinimumOS(f.pool, f.prep, f.verifier, "27.0")
	if err != nil {
		t.Fatal(err)
	}
	profile, signer := issuerTestConfig(t)
	handler, err := NewADEHTTPHandler(ADEHTTPConfig{Pool: f.pool, Core: core, Preparation: f.prep, Verifier: f.verifier, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: profile, Signer: signer, Minimum: minimum})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

// Every refusal on the ADE enrolment route before a MachineInfo document is
// verified names its closed step and cause on the span, the counter and the log,
// the public response stays the bare status it always was, and nothing the
// device sent appears in any emitted field.
func TestADEEnrolHandlerRefusalsNameTheirCause(t *testing.T) {
	f := newADEMinimumFixture(t)
	handler := adeRefusalHandler(t, f)
	maximum, err := f.verifier.MaximumBodyBytes()
	if err != nil {
		t.Fatal(err)
	}
	const serialMarker, udidMarker = "private-serial-marker", "private-udid-marker"
	const path = "/mdm/v1/ade/enroll"
	type testCase struct {
		name, method, target string
		body                 func(context.CancelFunc) io.Reader
		bounded              bool
		status               int
		refusal              string
	}
	bytesBody := func(b []byte) func(context.CancelFunc) io.Reader {
		return func(context.CancelFunc) io.Reader { return bytes.NewReader(b) }
	}
	cases := []testCase{
		{"method", http.MethodGet, path, bytesBody([]byte(serialMarker)), true, 400, "request/request-invalid"},
		{"path", http.MethodPost, "/mdm/v1/ade/private-path-marker", bytesBody([]byte(serialMarker)), true, 400, "request/request-invalid"},
		{"query", http.MethodPost, path + "?private-query-marker=" + udidMarker, bytesBody([]byte(serialMarker)), true, 400, "request/request-invalid"},
		{"unbounded context", http.MethodPost, path, bytesBody([]byte(serialMarker)), false, 503, "request/context-unbounded"},
		{"empty body", http.MethodPost, path, bytesBody(nil), true, 400, "request/body-empty"},
		{"oversized body", http.MethodPost, path, bytesBody(bytes.Repeat([]byte(serialMarker), maximum/len(serialMarker)+2)), true, 400, "request/body-too-large"},
		{"unreadable body", http.MethodPost, path, func(context.CancelFunc) io.Reader { return adeRefusalReadError{} }, true, 400, "request/body-read-failed"},
		{"connection dropped while reading", http.MethodPost, path, func(cancel context.CancelFunc) io.Reader { return cancelOnRead{cancel} }, true, 503, "request/request-cancelled"},
		{"not a signed document", http.MethodPost, path, bytesBody([]byte(serialMarker + udidMarker)), true, 400, "machineinfo-verify/machineinfo-encoding"},
		{"well-formed DER that is not CMS", http.MethodPost, path, bytesBody([]byte{0x30, 0x00}), true, 400, "machineinfo-verify/machineinfo-cms-structure"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			var cancel context.CancelFunc
			if tc.bounded {
				ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
			} else {
				ctx, cancel = context.WithCancel(ctx)
			}
			defer cancel()
			request := httptest.NewRequestWithContext(ctx, tc.method, tc.target, tc.body(cancel))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != tc.status || response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" || len(response.Header()) != 1 {
				t.Fatalf("public response changed: status=%d want=%d body=%d header=%v", response.Code, tc.status, response.Body.Len(), response.Header())
			}
			signals.RequireRefusals(t, "ade-enrol", tc.refusal)
			signals.AssertPrivate(t, []byte(serialMarker), []byte(udidMarker), []byte("private-path-marker"), []byte("private-query-marker"), []byte("private-read-error-marker"))
		})
	}
	t.Run("context ends as verification starts", func(t *testing.T) {
		ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		requestContext := &cancelAfterReadCheck{Context: ctx, cancel: cancel}
		body := armOnEOF{Reader: strings.NewReader(serialMarker), armed: &requestContext.read}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequestWithContext(requestContext, http.MethodPost, path, body))
		if response.Code != http.StatusServiceUnavailable || response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store" || len(response.Header()) != 1 {
			t.Fatalf("public response changed: status=%d body length=%d", response.Code, response.Body.Len())
		}
		signals.RequireRefusals(t, "ade-enrol", "machineinfo-verify/machineinfo-unavailable")
		signals.AssertPrivate(t, []byte(serialMarker))
	})
	// An admitted refusal never leaks a source location either: the old
	// file:line site value is gone from every emitted field.
	ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil))
	for _, record := range signals.Records {
		if strings.Contains(record.Body().AsString(), "ade.enrol.refused") {
			t.Fatal("the stopgap site log line is still emitted")
		}
	}
}

func TestADEEnrolBridgeMachineInfoRefusalNamesItsCause(t *testing.T) {
	f := newADEMinimumFixture(t)
	core, err := adebridge.NewBridgeCore(f.prep, f.verifier)
	if err != nil {
		t.Fatal(err)
	}
	ctx, signals := obstest.CaptureDeviceSignals(f.ctx, t)
	prepared, err := f.prep.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The public HTTP handler can never create a zero proof. Exercise the
	// real reservation operation and feed its error to the HTTP emitter.
	reservation, err := core.BeginReservation(ctx, tx, prepared, machineinfo.VerifiedClaims{}, "SYNTHETIC-MINIMUM-MACOS")
	if err == nil || reservation != nil {
		t.Fatal("a reservation was returned without verified claims")
	}
	if cause, ok := obs.BridgeCauseOf(err); !ok || cause != obs.CauseADEEnrolBridgeRecheck || err.Error() != "ADE bridge authority unavailable" || errors.Is(err, machineinfo.ErrInvalidSignature) {
		t.Fatalf("shared bridge refusal changed: cause=%q named=%t error=%v", cause, ok, err)
	}
	if cause, ok := obs.BridgeCauseOf(adeRecheckRefusal(ctx, err)); !ok || cause != obs.CauseADEEnrolBridgeRecheck {
		t.Fatalf("SCEP bridge cause changed: cause=%q named=%t", cause, ok)
	}
	err = adeStage(obs.StepADEEnrolBridgeReserve, err)
	recordADEEnrolRefusalOf(ctx, adeEnrolRefusal(obs.StepADEEnrolCommit, err), http.StatusServiceUnavailable, err)
	signals.RequireRefusals(t, "ade-enrol", "bridge-reserve/machineinfo-claims-proof")
	signals.AssertPrivate(t, []byte("SYNTHETIC-MINIMUM-MACOS"), []byte(adeMinimumMacSerial))
}

// The floor (BMC-0233) keeps its responses and its refusal slots. It also names
// the cause of each refusal on the span, counter and log, and records nothing
// when it admits.
func TestADEMinimumOSRefusalsNameTheirCause(t *testing.T) {
	f := newADEMinimumFixture(t)
	g, err := NewADEMinimumOS(f.pool, f.prep, f.verifier, "27.0")
	if err != nil {
		t.Fatal(err)
	}
	serve := func(t *testing.T, o adeMinimumObservation) (*httptest.ResponseRecorder, bool, *obstest.DeviceSignals) {
		t.Helper()
		ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		w := httptest.NewRecorder()
		admitted, _ := g.admit(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/mdm/v1/ade/enroll", nil), o)
		return w, admitted, signals
	}
	expect := func(t *testing.T, o adeMinimumObservation, status int, refusals ...string) {
		t.Helper()
		w, admitted, signals := serve(t, o)
		if admitted || w.Code != status {
			t.Fatalf("admitted=%v status=%d, want refusal %d", admitted, w.Code, status)
		}
		signals.RequireRefusals(t, "ade-enrol", refusals...)
		signals.AssertPrivate(t, []byte(adeMinimumMacSerial), []byte("J274AP"), []byte("26.4"))
	}
	t.Run("catalogue unavailable", func(t *testing.T) {
		expect(t, macObservation("26.4", ptr(true), ptr("J274AP")), 503, "minimum-os/minimum-os-catalogue-unavailable")
	})
	seedADEMinimumCatalogue(f.ctx, t, f.pool)
	t.Run("software update required", func(t *testing.T) {
		expect(t, macObservation("26.4", ptr(true), ptr("J274AP")), 403, "minimum-os/minimum-os-update-required")
	})
	t.Run("update not supported", func(t *testing.T) {
		expect(t, macObservation("26.3", nil, ptr("J274AP")), 403, "minimum-os/minimum-os-update-not-supported")
	})
	t.Run("os version unavailable", func(t *testing.T) {
		expect(t, macObservation("", ptr(true), ptr("J274AP")), 403, "minimum-os/minimum-os-version-unavailable")
	})
	t.Run("update device id unavailable", func(t *testing.T) {
		expect(t, macObservation("26.2", ptr(true), nil), 403, "minimum-os/minimum-os-update-device-unavailable")
	})
	t.Run("no eligible release", func(t *testing.T) {
		expect(t, macObservation("26.1", ptr(true), ptr("J132AP")), 403, "minimum-os/minimum-os-no-eligible-release")
	})
	t.Run("admitted records nothing", func(t *testing.T) {
		w, admitted, signals := serve(t, macObservation("27.0", nil, nil))
		if !admitted || w.Code != http.StatusOK {
			t.Fatalf("admitted=%v status=%d", admitted, w.Code)
		}
		signals.RequireRefusals(t, "ade-enrol")
	})
	for name, table := range map[string]string{"assignment check unavailable": "mdm_instance_credentials"} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.migration.Exec(f.ctx, `REVOKE SELECT ON `+table+` FROM brewmdm_app`); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := f.migration.Exec(f.ctx, `GRANT SELECT ON `+table+` TO brewmdm_app`); err != nil {
					t.Fatal(err)
				}
			}()
			expect(t, macObservation("26.4", ptr(true), ptr("J274AP")), 503, "minimum-os/minimum-os-assignment-unavailable")
		})
	}
	t.Run("refusal record unavailable", func(t *testing.T) {
		if _, err := f.migration.Exec(f.ctx, `REVOKE INSERT,UPDATE ON mdm_ade_minimum_refusal_slots FROM brewmdm_app`); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := f.migration.Exec(f.ctx, `GRANT INSERT,UPDATE ON mdm_ade_minimum_refusal_slots TO brewmdm_app`); err != nil {
				t.Fatal(err)
			}
		}()
		// The refusal is never converted into admission. One request records
		// exactly one refusal, the floor's own reason; the failed slot write is a
		// separate closed log line and never a second refusal.
		w, admitted, signals := serve(t, macObservation("26.3", nil, ptr("J274AP")))
		if admitted || w.Code != http.StatusForbidden {
			t.Fatalf("admitted=%v status=%d, want refusal 403", admitted, w.Code)
		}
		signals.RequireRefusals(t, "ade-enrol", "minimum-os/minimum-os-update-not-supported")
		signals.AssertPrivate(t, []byte(adeMinimumMacSerial), []byte("J274AP"), []byte("26.3"))
		failures := 0
		for _, record := range signals.Records {
			if record.Body().AsString() == adeMinimumRefusalRecordFailedLog {
				failures++
			}
		}
		if failures != 1 {
			t.Fatalf("record-failure log lines = %d, want exactly 1", failures)
		}
	})
}
