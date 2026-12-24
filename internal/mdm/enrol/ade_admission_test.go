package enrol

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
)

// An admitted ADE enrolment emits one info log with the closed platform and
// nothing else, for macOS and for iOS (the one family covering iPhone and iPad),
// while the response stays the signed profile it always was.
func TestADEAdmissionLogsTheClosedPlatform(t *testing.T) {
	for _, tc := range []struct {
		name     string
		platform Platform
		want     string
	}{{"macOS", PlatformMacOS, "macOS"}, {"iOS", PlatformIOS, "iOS"}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mdm/v1/ade/enroll", nil)
			response := httptest.NewRecorder()
			profile := Profile{Payload: []byte("private-payload-marker"), Signed: []byte("private-signed-profile-marker")}
			admitADEEnrolment(response, request, profile, tc.platform)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/x-apple-aspen-config" || response.Body.String() != "private-signed-profile-marker" {
				t.Fatalf("response changed: %d %v %q", response.Code, response.Header(), response.Body.String())
			}
			if len(signals.Records) != 1 {
				t.Fatalf("%d log records, want one", len(signals.Records))
			}
			record := signals.Records[0]
			fields := map[string]any{}
			record.WalkAttributes(func(kv attribute.KeyValue) bool { fields[string(kv.Key)] = kv.Value.AsInterface(); return true })
			if record.Severity() != otellog.SeverityInfo || record.Body().AsString() != "brewmdm.ade.enrol.admitted" || fields["brewmdm.ade.platform"] != tc.want || len(fields) != 3 {
				t.Fatalf("record severity=%v body=%q fields=%v", record.Severity(), record.Body().AsString(), fields)
			}
			signals.RequireRefusals(t, "ade-enrol")
			signals.AssertPrivate(t, []byte("private-payload-marker"), []byte("private-signed-profile-marker"))
		})
	}
}

func TestADEAdmissionPlatformMapIsClosed(t *testing.T) {
	for platform, want := range map[Platform]obs.ADEEnrolPlatform{PlatformMacOS: obs.ADEEnrolPlatformMacOS, PlatformIOS: obs.ADEEnrolPlatformIOS, "": "", "tvOS": ""} {
		if got := closedADEEnrolPlatform(platform); got != want {
			t.Errorf("closedADEEnrolPlatform(%q) = %q, want %q", platform, got, want)
		}
	}
	// An unmapped platform still delivers the profile but logs nothing.
	ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
	response := httptest.NewRecorder()
	admitADEEnrolment(response, httptest.NewRequestWithContext(ctx, http.MethodPost, "/mdm/v1/ade/enroll", nil), Profile{Signed: []byte("x")}, "")
	if response.Code != http.StatusOK || len(signals.Records) != 0 {
		t.Fatalf("status=%d records=%d", response.Code, len(signals.Records))
	}
}

// consumeADE and renewADE must route their final recheck through
// adeRecheckRefusal: a bare `err != nil || ctx.Err() != nil` guard that returns
// ErrIdentityRefused is what swallowed the bridge's cause.
func TestADEIdentityPersistenceDoesNotSwallowTheRecheckCause(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "ade_identity.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"consumeADE", "renewADE"} {
		var function *ast.FuncDecl
		for _, declaration := range file.Decls {
			if fn, ok := declaration.(*ast.FuncDecl); ok && fn.Name.Name == name && fn.Recv != nil {
				function = fn
			}
		}
		if function == nil {
			t.Fatalf("%s not found", name)
		}
		recheck, swallowed := 0, 0
		ast.Inspect(function.Body, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CallExpr:
				if ident, ok := n.Fun.(*ast.Ident); ok && ident.Name == "adeRecheckRefusal" {
					recheck++
				}
			case *ast.BinaryExpr:
				// `err != nil || ctx.Err() != nil`, the swallowing guard.
				if n.Op != token.LOR {
					return true
				}
				if call, ok := n.Y.(*ast.BinaryExpr); ok && call.Op == token.NEQ {
					if c, ok := call.X.(*ast.CallExpr); ok {
						if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Err" {
							swallowed++
						}
					}
				}
			}
			return true
		})
		if recheck != 1 || swallowed != 0 {
			t.Errorf("%s: adeRecheckRefusal calls=%d, swallowing ctx.Err guards=%d; want 1 and 0", name, recheck, swallowed)
		}
	}
}

func isIdentityRefused(err error) bool { return errors.Is(err, ErrIdentityRefused) }

// The final recheck refusal keeps its outward form and now names the check.
func TestADERecheckRefusalKeepsTheCause(t *testing.T) {
	live := context.Background()
	cancelled, cancel := context.WithCancel(live)
	cancel()
	for name, tc := range map[string]struct {
		ctx   context.Context
		err   error
		cause obs.Cause
	}{
		"bridge expired":         {live, causeOnly{obs.CauseADEEnrolBridgeExpired}, obs.CauseADEEnrolBridgeExpired},
		"bridge assignment":      {live, causeOnly{obs.CauseADEEnrolBridgeAssignmentUnproven}, obs.CauseADEEnrolBridgeAssignmentUnproven},
		"native origin changed":  {live, ErrIdentityRefused, obs.CauseADEEnrolDependencyUnavailable},
		"request already ended":  {cancelled, context.Canceled, obs.CauseADEEnrolRequestCancelled},
		"deadline exceeded":      {live, context.DeadlineExceeded, obs.CauseADEEnrolRequestCancelled},
		"unclosed cause dropped": {live, causeOnly{obs.Cause("private-cause-marker")}, obs.CauseADEEnrolDependencyUnavailable},
	} {
		got := adeRecheckRefusal(tc.ctx, tc.err)
		if got == nil || !isIdentityRefused(got) || got.Error() != ErrIdentityRefused.Error() {
			t.Errorf("%s: outward refusal changed: %v", name, got)
			continue
		}
		if cause, _ := obs.CauseOf(got); cause != tc.cause {
			t.Errorf("%s: cause %q, want %q", name, cause, tc.cause)
		}
	}
	if err := adeRecheckRefusal(live, nil); err != nil {
		t.Fatalf("a clean recheck refused: %v", err)
	}
	if err := adeRecheckRefusal(cancelled, nil); !isIdentityRefused(err) {
		t.Fatalf("an ended request was not refused: %v", err)
	}
	// Only a bridge cause reaches the SCEP route as a bridge cause.
	if _, ok := obs.BridgeCauseOf(adeRecheckRefusal(live, causeOnly{obs.CauseADEEnrolMachineInfoChain})); ok {
		t.Fatal("a MachineInfo cause was reported as a bridge cause")
	}
}
