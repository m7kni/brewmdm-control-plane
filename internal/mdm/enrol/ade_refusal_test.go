package enrol

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func requireADERefusal(t *testing.T, err error, step obs.Step, cause obs.Cause) {
	t.Helper()
	if err == nil {
		t.Fatalf("refusal %s/%s expected, got success", step, cause)
	}
	want := obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: step, Cause: cause}
	if got, named := obs.RefusalOf(err); !named || got != want {
		t.Fatalf("refusal %+v (named=%t), want %+v", got, named, want)
	}
}

func TestADEEnrolCauseDerivation(t *testing.T) {
	bridge := fmt.Errorf("wrapped: %w", causeOnly{obs.CauseADEEnrolBridgeExpired})
	for name, tc := range map[string]struct {
		err  error
		want obs.Cause
	}{
		"bridge cause kept":             {bridge, obs.CauseADEEnrolBridgeExpired},
		"machineinfo cause kept":        {fmt.Errorf("wrapped: %w", causeOnly{obs.CauseADEEnrolMachineInfoChain}), obs.CauseADEEnrolMachineInfoChain},
		"cancelled context":             {context.Canceled, obs.CauseADEEnrolRequestCancelled},
		"expired context":               {fmt.Errorf("query: %w", context.DeadlineExceeded), obs.CauseADEEnrolRequestCancelled},
		"error text is never a cause":   {errors.New("serial SN123 not found"), obs.CauseADEEnrolDependencyUnavailable},
		"outside the vocabulary":        {causeOnly{obs.Cause("core.go:557")}, obs.CauseADEEnrolDependencyUnavailable},
		"plain refusal has no cause":    {ErrIdentityRefused, obs.CauseADEEnrolDependencyUnavailable},
		"untagged machineinfo sentinel": {machineinfo.ErrUnsupported, obs.CauseADEEnrolDependencyUnavailable},
	} {
		if got := adeEnrolCause(tc.err); got != tc.want {
			t.Errorf("%s: cause %q, want %q", name, got, tc.want)
		}
	}
	// A stage attaches its step to an unnamed error and never overwrites one that
	// already names its own.
	named := identityRefused(obs.StepADEEnrolAssignmentRead, obs.CauseADEEnrolDeviceNotAssigned)
	var rewrapped adeStageFailure
	if errors.As(adeStage(obs.StepADEEnrolCommit, named), &rewrapped) {
		t.Fatal("a named refusal was overwritten by an outer stage")
	}
	requireADERefusal(t, adeStage(obs.StepADEEnrolCommit, named), obs.StepADEEnrolAssignmentRead, obs.CauseADEEnrolDeviceNotAssigned)
	requireADERefusal(t, adeStage(obs.StepADEEnrolCommit, errors.New("x")), obs.StepADEEnrolCommit, obs.CauseADEEnrolDependencyUnavailable)
	if !errors.Is(adeStage(obs.StepADEEnrolCommit, named), ErrIdentityRefused) || !errors.Is(identityRefusedFrom(obs.StepADEEnrolCommit, errors.New("x")), ErrIdentityRefused) {
		t.Fatal("identity refusals no longer match ErrIdentityRefused")
	}
	if identityRefused(obs.StepADEEnrolCommit, obs.CauseADEEnrolBridgeExpired).Error() != ErrIdentityRefused.Error() {
		t.Fatal("public message changed")
	}
}

type causeOnly struct{ cause obs.Cause }

func (causeOnly) Error() string            { return "MachineInfo refused" }
func (c causeOnly) ClosedCause() obs.Cause { return c.cause }

// Each issuer construction refusal names its cause without opening a
// connection: the constructor is static composition only.
func TestADEIssuerConstructionRefusalsNameTheirCause(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	core, err := adebridge.NewBridgeCore(f.prep, f.verifier)
	if err != nil {
		t.Fatal(err)
	}
	config, signer := issuerTestConfig(t)
	config.ProfileUUID, config.MDMUUID, config.SCEPUUID = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	push := storeIssuerPush(f.ctx, t, f.pool, f.manager, &config)
	if issuer, err := NewADEIssuer(f.pool, core, f.prep, f.verifier, config, signer, push); err != nil || issuer == nil {
		t.Fatalf("valid issuer refused: %v", err)
	}
	other, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	opaque := *config.CheckInURL
	opaque.Opaque = "//other.example.invalid/unchecked"
	for _, tc := range []struct {
		name   string
		mutate func(*Config)
		core   *adebridge.BridgeCore
		v      *machineinfo.Verifier
		push   *PreparedADEPushInputs
		signer ProfileSigner
		cause  obs.Cause
	}{
		{"no core", func(*Config) {}, nil, f.verifier, push, signer, obs.CauseADEEnrolIssuerDependencies},
		{"foreign verifier", func(*Config) {}, core, other, push, signer, obs.CauseADEEnrolIssuerDependencies},
		{"no prepared push inputs", func(*Config) {}, core, f.verifier, nil, signer, obs.CauseADEEnrolIssuerDependencies},
		{"no signer", func(*Config) {}, core, f.verifier, push, nil, obs.CauseADEEnrolIssuerSignerMissing},
		{"no identifier", func(c *Config) { c.Identifier = "" }, core, f.verifier, push, signer, obs.CauseADEEnrolIssuerConfiguration},
		{"no profile uuid", func(c *Config) { c.ProfileUUID = "" }, core, f.verifier, push, signer, obs.CauseADEEnrolIssuerConfiguration},
		{"opaque check-in URL", func(c *Config) { c.CheckInURL = &opaque }, core, f.verifier, push, signer, obs.CauseADEEnrolIssuerConfiguration},
		{"no signing chain", func(c *Config) { c.SigningChain = nil }, core, f.verifier, push, signer, obs.CauseADEEnrolIssuerSigningChain},
		{"nil signing certificate", func(c *Config) { c.SigningChain = []*x509.Certificate{nil} }, core, f.verifier, push, signer, obs.CauseADEEnrolIssuerSigningChain},
		{"malformed signing certificate", func(c *Config) { c.SigningChain = []*x509.Certificate{{Raw: []byte("not a certificate")}} }, core, f.verifier, push, signer, obs.CauseADEEnrolIssuerSigningChain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config
			tc.mutate(&c)
			issuer, err := NewADEIssuer(f.pool, tc.core, f.prep, tc.v, c, tc.signer, tc.push)
			if issuer != nil || !errors.Is(err, ErrIdentityRefused) {
				t.Fatalf("invalid issuer admitted: %v", err)
			}
			requireADERefusal(t, err, obs.StepADEEnrolIssuerNew, tc.cause)
		})
	}

	// Issue refuses a forged issuer or zero claims at admission with a cause.
	issuer, err := NewADEIssuer(f.pool, core, f.prep, f.verifier, config, signer, push)
	if err != nil {
		t.Fatal(err)
	}
	// The prepared push inputs are bound to the exact context they were prepared
	// under, so Issue must be given that same context.
	ctx := f.ctx
	if _, _, err = issuer.Issue(ctx, machineinfo.VerifiedClaims{}); err == nil {
		t.Fatal("zero claims issued")
	} else {
		requireADERefusal(t, err, obs.StepADEEnrolIssuerAdmit, obs.CauseADEEnrolMachineInfoClaimsProof)
	}
	var nilIssuer *ADEIssuer
	_, _, err = nilIssuer.Issue(ctx, machineinfo.VerifiedClaims{})
	requireADERefusal(t, err, obs.StepADEEnrolIssuerAdmit, obs.CauseADEEnrolIssuerNotReady)
	copied := *issuer
	_, _, err = copied.Issue(ctx, machineinfo.VerifiedClaims{})
	requireADERefusal(t, err, obs.StepADEEnrolIssuerAdmit, obs.CauseADEEnrolIssuerNotReady)
}

func TestADEPushInputsRefusalsNameTheirCause(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	if _, err := PrepareADEPushInputs(context.Background(), f.pool, f.manager, "com.apple.mgmt.fixture-topic"); err == nil {
		t.Fatal("unbounded context admitted")
	} else {
		requireADERefusal(t, err, obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	if _, err := PrepareADEPushInputs(ctx, f.pool, f.manager, ""); err == nil {
		t.Fatal("empty topic admitted")
	} else {
		requireADERefusal(t, err, obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	// No push certificate stored yet: a dependency, not a verdict on the device.
	if _, err := PrepareADEPushInputs(ctx, f.pool, f.manager, "com.apple.mgmt.fixture-topic"); err == nil {
		t.Fatal("missing push certificate admitted")
	} else {
		requireADERefusal(t, err, obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolDependencyUnavailable)
	}
	config, _ := issuerTestConfig(t)
	push := storeIssuerPush(ctx, t, f.pool, f.manager, &config)
	if _, err := PrepareADEPushInputs(ctx, f.pool, f.manager, "com.apple.mgmt.another-topic"); err == nil {
		t.Fatal("a different topic was admitted")
	} else {
		requireADERefusal(t, err, obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	}
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = push.compare(ctx, tx, false); err != nil {
		t.Fatalf("unchanged custody refused: %v", err)
	}
	var nilInputs *PreparedADEPushInputs
	requireADERefusal(t, nilInputs.compare(ctx, tx, false), obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushInputsInvalid)
	changed := *push
	changed.owner = &changed
	changed.coordinate = []byte(`{"moved":true}`)
	requireADERefusal(t, changed.compare(ctx, tx, false), obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushCustodyChanged)
	changed = *push
	changed.owner = &changed
	changed.custody = []byte(`{"moved":true}`)
	requireADERefusal(t, changed.compare(ctx, tx, false), obs.StepADEEnrolPushPrepare, obs.CauseADEEnrolPushCustodyChanged)
}

// Every error leaving the issuer pipeline carries a closed step and cause: no
// bare return of an untagged error, no zero-argument identityRefused(), and no
// cause that is not an obs constant. A file:line site cannot return.
func TestADEIssuerPipelineErrorsAreAllTagged(t *testing.T) {
	tagged := map[string]bool{"identityRefused": true, "identityRefusedFrom": true, "adeStage": true, "adeFail": true}
	for _, path := range []string{"ade_issuer.go", "ade_push_inputs.go", "ade_profile_select.go"} {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			function, ok := declaration.(*ast.FuncDecl)
			if !ok || function.Body == nil {
				continue
			}
			ast.Inspect(function.Body, func(node ast.Node) bool {
				switch node := node.(type) {
				case *ast.FuncLit:
					return false // local helpers return values, not pipeline errors
				case *ast.CallExpr:
					name, ok := node.Fun.(*ast.Ident)
					if !ok {
						return true
					}
					switch name.Name {
					case "identityRefused", "adeFail":
						want := 2
						if name.Name == "adeFail" {
							want = 3
						}
						if len(node.Args) < want {
							t.Errorf("%s: %s names no step and cause", path, name.Name)
							return true
						}
						for _, arg := range node.Args[:2] {
							selector, ok := arg.(*ast.SelectorExpr)
							if pkg, isIdent := selector.X.(*ast.Ident); !ok || !isIdent || pkg.Name != "obs" {
								t.Errorf("%s: %s argument is not an obs constant", path, name.Name)
							}
						}
					case "refusalSite", "identityRefusalSite":
						t.Errorf("%s: the file:line site stopgap returned", path)
					}
				case *ast.ReturnStmt:
					switch function.Name.Name {
					case "Issue", "PrepareADEPushInputs", "prepareCurrentADEPushInputs", "compare", "NewADEIssuer", "assignedADEProfile":
					default:
						return true
					}
					last := node.Results[len(node.Results)-1]
					if ident, ok := last.(*ast.Ident); ok && ident.Name == "nil" {
						return true
					}
					call, ok := last.(*ast.CallExpr)
					if !ok {
						t.Errorf("%s:%s: error returned without a closed step and cause", path, function.Name.Name)
						return true
					}
					if name, ok := call.Fun.(*ast.Ident); !ok || !tagged[name.Name] {
						t.Errorf("%s:%s: error returned without a closed step and cause", path, function.Name.Name)
					}
				}
				return true
			})
		}
	}
}
