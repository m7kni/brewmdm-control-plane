package enrol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	adeMinimumMacSerial   = "MACSERIAL"
	adeMinimumPhoneSerial = "IPHONESERIAL"
)

type adeMinimumFixture struct {
	ctx       context.Context
	pool      *pgxpool.Pool
	migration *pgxpool.Pool
	prep      *ade.CredentialPreparation
	verifier  *machineinfo.Verifier
	manager   *brewcrypto.InstanceDEKManager
}

// newADEMinimumFixture: one instance, one ADE server ("server") whose synced
// readback assigns MACSERIAL to a locally defined macOS profile and
// IPHONESERIAL to a locally defined iOS profile. No VerifiedClaims are made.
func newADEMinimumFixture(t *testing.T) adeMinimumFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	t.Cleanup(cancel)
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	var instance string
	if err = pool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("synthetic ADE minimum OS wrapping"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: key[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := ade.NewCredentialPreparation(pool, factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := ade.NewPreparedTokenCustody(pool, prep)
	if err != nil {
		t.Fatal(err)
	}
	wire := ade.ClientConfig{UserAgent: "BrewMDM ADE minimum OS component", Transport: identityWire(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" {
			t.Fatal("fixture egress refused")
		}
		body := ""
		switch r.URL.Path {
		case "/session":
			body = `{"auth_session_token":"synthetic-session"}`
		case "/account":
			body = `{"server_uuid":"server","server_name":"fixture","admin_id":"fixture"}`
		default:
			t.Fatalf("unexpected fixture request %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	token, err := json.Marshal(map[string]string{"consumer_key": "synthetic", "consumer_secret": "synthetic", "access_token": "synthetic", "access_secret": "synthetic", "access_token_expiry": time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	if err = custody.Import(ctx, token, "", wire); err != nil {
		t.Fatal(err)
	}
	coordinates, err := custody.Coordinates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	store, err := adesync.NewPostgresStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	binding := adesync.Binding{ServerID: "server", CredentialVersion: coordinates.Version}
	const macProfile, iosProfile = "SYNTHETIC-MINIMUM-MACOS", "SYNTHETIC-MINIMUM-IOS"
	tx, err := store.BeginSync(ctx, binding)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	devices := []ade.Device{}
	for serial, profile := range map[string]string{adeMinimumMacSerial: macProfile, adeMinimumPhoneSerial: iosProfile} {
		p, s := profile, ade.ProfileStatus("assigned")
		devices = append(devices, ade.Device{SerialNumber: serial, ProfileUUID: &p, ProfileStatus: &s})
	}
	if err = tx.Apply(ctx, devices, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx, adesync.Cursor{Value: "minimum-os", ObservedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	tx.Close(ctx)
	for profile, platform := range map[string]string{macProfile: "macos", iosProfile: "ios"} {
		if err = store.PutDefinedProfile(ctx, binding, profile, adesync.Target{Platform: platform, Major: 27}, ade.ProfileDefinition{ProfileName: "Synthetic " + platform}); err != nil {
			t.Fatal(err)
		}
	}
	v, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	// The fixture's own assignment is what the floor's check must see.
	prepared, err := prep.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := assignedADEProfile(ctx, pool, prepared.Facts().ServerID, adeMinimumMacSerial, PlatformMacOS); err != nil || got != macProfile {
		t.Fatalf("fixture macOS assignment %q %v", got, err)
	}
	prepared.Close()
	return adeMinimumFixture{ctx: ctx, pool: pool, migration: h.MigrationPool(), prep: prep, verifier: v, manager: manager}
}

func TestADEMinimumOSConstruction(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	other, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	maximum, err := f.verifier.MaximumOSVersionBytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, minimum := range []string{"", "27.x", "027", "27.", " 27", "1" + strings.Repeat("0", maximum)} {
		if g, err := NewADEMinimumOS(f.pool, f.prep, f.verifier, minimum); err == nil || g != nil {
			t.Fatalf("minimum %q admitted", minimum)
		}
	}
	if g, err := NewADEMinimumOS(nil, f.prep, f.verifier, "27.0"); err == nil || g != nil {
		t.Fatal("nil pool admitted")
	}
	if g, err := NewADEMinimumOS(f.pool, nil, f.verifier, "27.0"); err == nil || g != nil {
		t.Fatal("nil preparation admitted")
	}
	if g, err := NewADEMinimumOS(f.pool, f.prep, nil, "27.0"); err == nil || g != nil {
		t.Fatal("nil verifier admitted")
	}
	g, err := NewADEMinimumOS(f.pool, f.prep, f.verifier, "27.0")
	if err != nil {
		t.Fatal(err)
	}
	if !g.matches(f.pool, f.prep, f.verifier) || g.matches(f.pool, f.prep, other) || g.matches(nil, f.prep, f.verifier) || g.matches(f.pool, nil, f.verifier) {
		t.Fatal("gate composition identity")
	}
	copied := *g
	if copied.matches(f.pool, f.prep, f.verifier) {
		t.Fatal("copied gate matched")
	}

	// The MachineInfo handler is refused without the SAME gate.
	core, err := adebridge.NewBridgeCore(f.prep, f.verifier)
	if err != nil {
		t.Fatal(err)
	}
	profile, signer := issuerTestConfig(t)
	valid := ADEHTTPConfig{Pool: f.pool, Core: core, Preparation: f.prep, Verifier: f.verifier, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: profile, Signer: signer, Minimum: g}
	if handler, err := NewADEHTTPHandler(valid); err != nil || handler == nil {
		t.Fatalf("valid ADE handler refused: %v", err)
	}
	foreignVerifier, err := NewADEMinimumOS(f.pool, f.prep, other, "27.0")
	if err != nil {
		t.Fatal(err)
	}
	for name, minimum := range map[string]*ADEMinimumOS{"absent": nil, "copied": &copied, "foreign verifier": foreignVerifier} {
		c := valid
		c.Minimum = minimum
		if handler, err := NewADEHTTPHandler(c); err == nil || handler != nil {
			t.Fatalf("%s floor gate admitted the ADE handler", name)
		}
	}
}

// The floor hook must run in ServeHTTP after the MachineInfo verification and
// before any push-input load or issue, and a refusal must end the request.
func TestADEMachineInfoHandlerRunsTheFloorBeforePushInputs(t *testing.T) {
	serve, issue := adeMachineInfoMethods(t)
	// The floor and Platform SSO each have an admit method. Count only
	// calls on the minimum OS gate, including in the refusal check.
	isFloorMethod := func(fun ast.Expr) bool {
		method, ok := fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		receiver, ok := method.X.(*ast.SelectorExpr)
		return ok && receiver.Sel.Name == "Minimum"
	}
	var order []string
	// The floor returns a decision and a cause. Its own decision must
	// immediately end the request on refusal, before the SSO gate runs.
	guarded := false
	for i, stmt := range serve.Body.List {
		assign, ok := stmt.(*ast.AssignStmt)
		if !ok || len(assign.Lhs) != 2 || len(assign.Rhs) != 1 || i+1 == len(serve.Body.List) {
			continue
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			continue
		}
		method, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || method.Sel.Name != "admit" || !isFloorMethod(method) {
			continue
		}
		decision, ok := assign.Lhs[0].(*ast.Ident)
		check, isIf := serve.Body.List[i+1].(*ast.IfStmt)
		if !ok || !isIf || check.Init != nil || len(check.Body.List) != 1 {
			continue
		}
		if u, ok := check.Cond.(*ast.UnaryExpr); ok && u.Op == token.NOT {
			if id, ok := u.X.(*ast.Ident); ok && id.Name == decision.Name {
				_, guarded = check.Body.List[0].(*ast.ReturnStmt)
			}
		}
	}
	inspectADEMachineInfoPath(serve, issue, func(n ast.Node) bool {
		if n, ok := n.(*ast.CallExpr); ok {
			name := ""
			switch fun := n.Fun.(type) {
			case *ast.SelectorExpr:
				name = fun.Sel.Name
			case *ast.Ident:
				name = fun.Name
			}
			if (name == "observe" || name == "admit") && !isFloorMethod(n.Fun) {
				return true
			}
			switch name {
			case "Verify", "observe", "admit", "issue", "PrepareADEPushInputs", "prepareCurrentADEPushInputs", "Issue":
				order = append(order, name)
			}
		}
		return true
	})
	if strings.Join(order, ",") != "Verify,observe,admit,issue,prepareCurrentADEPushInputs,Issue" {
		t.Fatalf("ADE MachineInfo handler call order %v", order)
	}
	if !guarded {
		t.Fatal("a floor refusal does not end the ADE MachineInfo request")
	}
}

func adeMachineInfoMethods(t *testing.T) (serve, issue *ast.FuncDecl) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "ade_http.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv == nil {
			continue
		}
		switch fn.Name.Name {
		case "ServeHTTP":
			serve = fn
		case "issue":
			issue = fn
		}
	}
	if serve == nil || issue == nil {
		t.Fatal("ADE ServeHTTP or shared issue method not found")
	}
	return serve, issue
}

// Follow the shared issuance method at the actual direct-enrolment call site,
// so moving either gate after that call still fails the order checks.
func inspectADEMachineInfoPath(serve, issue *ast.FuncDecl, visit func(ast.Node) bool) {
	ast.Inspect(serve.Body, func(n ast.Node) bool {
		if !visit(n) {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "issue" {
				if recv, ok := sel.X.(*ast.Ident); ok && recv.Name == serve.Recv.List[0].Names[0].Name {
					ast.Inspect(issue.Body, visit)
				}
			}
		}
		return true
	})
}
