package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// commandKeyVerdict records how one brewmdmd subcommand meets #1418 AC1:
// before its first write, every subcommand that opens a database pool checks
// each key domain against its key-check row, and a wrong key leaves the
// database unchanged. The proof is checked by what its own function (and the
// test helpers it calls) names, never by what its file names.
type commandKeyVerdict struct {
	// proof names the test that runs the subcommand through run with a wrong
	// key and requires the stored-key refusal with unchanged rows. Its file
	// must name the subcommand.
	proof string
	// domains lists the key domains the proof must refuse a wrong key for.
	// Empty means every domain in keyDomainSettings; a narrower list needs a
	// reason in domainReason.
	domains []string
	// domainReason explains a narrower domains list.
	domainReason string
	// readOnly explains a subcommand that never writes the database.
	readOnly string
}

// The empty name is the serving start (no arguments).
var commandKeyVerdicts = map[string]commandKeyVerdict{
	"":                            {proof: "TestRecoveryStartsFromAPopulatedDumpAndRefusesWrongKeys"},
	oidcConfigCommand:             {proof: "TestRecoveryStartsFromAPopulatedDumpAndRefusesWrongKeys"},
	recoveryCheckCommand:          {proof: "TestRecoveryStartsFromAPopulatedDumpAndRefusesWrongKeys", readOnly: "one read-only transaction that requires every recorded key"},
	"mdm-restore-renewal-profile": {proof: "TestOperatorWritersRefuseWrongDurableKeys"},
	"mdm-import-push":             {proof: "TestMDMImportKeyFiles"},
	"mdm-enrollment-profile":      {proof: "TestMDMImportKeyFiles"},
	"mdm-import-ade":              {proof: "TestADEHostCommandsEncryptedCustody"},
	"mdm-ade-account":             {proof: "TestADEHostCommandsEncryptedCustody"},
	"mdm-ade":                     {proof: "TestADELifecyclePublicCustodyRuntime"},
	copyPackagesCommand:           {readOnly: "reads one setting in a read-only preflight and one SELECT, and writes only to the bucket"},
	nestedKeyReportCommand:        {readOnly: "report in a read-only transaction"},
	payloadReportCommand:          {readOnly: "report in a read-only transaction"},
	displayNameReportCommand:      {readOnly: "report in a read-only transaction"},
	userDisplayNameReportCommand:  {readOnly: "report in a read-only transaction"},
	"mdm-bootstrap":               {readOnly: "writes a new hierarchy directory and opens no database pool"},
	"mdm-issuing-request":         {readOnly: "writes a new issuing directory and opens no database pool"},
	"mdm-issuing-install":         {readOnly: "writes runtime material into an issuing directory and opens no database pool"},
}

// Functions that open a pool but leave the key check to their caller. Every
// other function in this package that calls openPool must call a key check
// itself.
var poolOpenersCheckedByCaller = map[string]string{
	"runStoredDeclarationReport":   "read-only report transaction",
	"runDisplayNameReport":         "read-only report transaction",
	"runUserDisplayNameReport":     "read-only report transaction",
	"bindAndAssembleServingServer": "serving start only, after runServer records its key checks",
	"newReceiptMaintenanceRuntime": "serving start only; its role can only prune resolve receipts",
	"prepareSchemaWithAssetKeys":   "prepareSchemaOnPool checks the keys on this pool before migrating",
	"prepareOIDCApplySchema":       "prepareSchemaOnPool checks the keys on this pool before migrating",
}

// keyDomainSettings maps each durable key domain to the setting whose wrong
// value a proof must refuse.
var keyDomainSettings = map[string]string{
	dataKeyDomain:   "BREWMDM_DEK_WRAPPING_KEY",
	lookupKeyDomain: "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY",
	mailKeyDomain:   config.MailQuotaKeyKey,
}

// Package-qualified setting names a proof may use instead of a literal.
var externalStringConstants = map[string]string{"MailQuotaKeyKey": config.MailQuotaKeyKey}

// Pool uses that read only, so they may come before the key check.
var readOnlyBeforeKeyCheck = []string{"Ping", "verifyDatabaseRole", "RequireStartupBindingSchema"}

var instanceKeyChecks = []string{"preflightCommandWrite", "preflightInstanceKeys", "checkInstanceKeys"}

func TestEverySubcommandHasADurableKeyVerdict(t *testing.T) {
	pkg := parseCommandPackage(t)
	dispatched := dispatchedCommands(t, pkg)
	for name := range dispatched {
		if _, ok := commandKeyVerdicts[name]; !ok {
			t.Errorf("subcommand %q has no durable key verdict: add a wrong-key proof or explain why it never writes", name)
		}
	}
	for name, verdict := range commandKeyVerdicts {
		if !dispatched[name] {
			t.Errorf("durable key verdict for %q names no dispatched subcommand", name)
		}
		if verdict.proof == "" {
			if verdict.readOnly == "" {
				t.Errorf("subcommand %q has neither a wrong-key proof nor a read-only reason", name)
			}
			continue
		}
		domains := verdict.domains
		if len(domains) == 0 {
			domains = slices.Sorted(maps.Keys(keyDomainSettings))
		} else if verdict.domainReason == "" {
			t.Errorf("subcommand %q narrows its key domains without a reason", name)
		}
		for _, gap := range pkg.proofGaps(verdict.proof, name, domains) {
			t.Errorf("subcommand %q: %s", name, gap)
		}
	}
}

func TestEveryPoolOpenerChecksDurableKeys(t *testing.T) {
	pkg := parseCommandPackage(t)
	seen := map[string]bool{}
	for _, file := range pkg.sources {
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name == "openPool" || !callsAny(fn.Body, "openPool") {
				continue
			}
			seen[fn.Name.Name] = true
			if _, delegated := poolOpenersCheckedByCaller[fn.Name.Name]; delegated {
				continue
			}
			if !callsAny(fn.Body, instanceKeyChecks...) {
				t.Errorf("%s opens a database pool without a durable key check", fn.Name.Name)
				continue
			}
			if problem := poolUseBeforeKeyCheck(fn); problem != "" {
				t.Errorf("%s %s", fn.Name.Name, problem)
			}
		}
	}
	for name := range poolOpenersCheckedByCaller {
		if !seen[name] {
			t.Errorf("stale delegated pool opener %s", name)
		}
	}
	// The delegation above is only sound while the schema step checks first.
	for _, file := range pkg.sources {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "prepareSchemaOnPool" {
				if first, ok := fn.Body.List[0].(*ast.IfStmt); !ok || first.Init == nil || !callsAny(first.Init, "preflightInstanceKeys") {
					t.Error("prepareSchemaOnPool must check durable keys before any other step")
				}
				return
			}
		}
	}
	t.Error("prepareSchemaOnPool not found")
}

// The guard's own behaviour, on synthetic source: each case is a way the
// real package could slip past it.

func TestGuardReadsEveryDispatchForm(t *testing.T) {
	fn := parseSyntheticFunc(t, `package main
const betaCommand = "beta"
func run(arguments []string) error {
	command := arguments[0]
	if "delta" == arguments[0] {
		return nil
	}
	switch arguments[0] {
	case "alpha", betaCommand:
		return nil
	}
	switch command {
	case "gamma":
		return nil
	default:
		return nil
	}
}`, "run")
	got, err := commandsFromRun(fn, map[string]string{"betaCommand": "beta"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"alpha", "beta", "gamma", "delta"} {
		if !got[want] {
			t.Errorf("dispatch parse missed %q in %v", want, got)
		}
	}
	unreadable := parseSyntheticFunc(t, `package main
func run(arguments []string) error {
	switch arguments[0] {
	case lookup():
		return nil
	}
	return nil
}`, "run")
	if _, err := commandsFromRun(unreadable, nil); err == nil {
		t.Error("a case this guard cannot read must fail the guard, not pass it")
	}
}

func TestGuardRequiresKeyCheckBeforePoolUse(t *testing.T) {
	for name, test := range map[string]struct {
		body string
		bad  bool
	}{
		"read-only probes then check": {body: `
	pool, closePool, err := openPool(ctx)
	defer closePool()
	_ = pool.Ping(ctx)
	_ = verifyDatabaseRole(ctx, pool)
	_ = preflightCommandWrite(ctx, pool, process)
	_ = write(ctx, pool)`},
		"check inside the first transaction": {body: `
	pool, closePool, err := openPool(ctx)
	_ = pgx.BeginTxFunc(ctx, pool, opts, func(tx pgx.Tx) error { return checkInstanceKeys(ctx, tx, process) })`},
		"write before check": {bad: true, body: `
	pool, closePool, err := openPool(ctx)
	_ = write(ctx, pool)
	_ = preflightCommandWrite(ctx, pool, process)`},
		"method write before check": {bad: true, body: `
	pool, closePool, err := openPool(ctx)
	_, _ = pool.Exec(ctx, "INSERT")
	_ = preflightCommandWrite(ctx, pool, process)`},
		"check of another pool before this one opens": {bad: true, body: `
	_ = preflightCommandWrite(ctx, other, process)
	pool, closePool, err := openPool(ctx)
	_ = write(ctx, pool)`},
	} {
		t.Run(name, func(t *testing.T) {
			fn := parseSyntheticFunc(t, "package main\nfunc opener() error {\n"+test.body+"\n\treturn nil\n}", "opener")
			got := poolUseBeforeKeyCheck(fn)
			if (got != "") != test.bad {
				t.Errorf("poolUseBeforeKeyCheck = %q, want a finding: %v", got, test.bad)
			}
		})
	}
}

func TestGuardProofMustNameItsOwnWrongKeyPerDomain(t *testing.T) {
	const source = `package main
const lookupSetting = "LOOKUP_SETTING"
	func TestProof(t *testing.T) {
	helperProof(t)
	t.Setenv("DEK_SETTING", "x")
	assertRecoveryWrongKey(t, run(ctx, []string{"the-command"}, out), lookupSetting)
	assertRecoveryWrongKey(t, run(ctx, nil, out), config.MailQuotaKeyKey)
}
	func helperProof(t *testing.T) {
	assertRecoveryWrongKey(t, run(ctx, nil, out), "DEK_SETTING")
}
	func TestOther(t *testing.T) {
	assertRecoveryWrongKey(t, run(ctx, []string{"other-command"}, out), "OTHER_SETTING")
}
	func TestNoAssertion(t *testing.T) {
	_ = []string{"the-command", "DEK_SETTING"}
}`
	file, err := parser.ParseFile(token.NewFileSet(), "synthetic_test.go", source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	pkg := commandPackage{tests: []*ast.File{file}}
	domains := map[string]string{"data": "DEK_SETTING", "lookup": "LOOKUP_SETTING", "mail": config.MailQuotaKeyKey}
	for name, test := range map[string]struct {
		proof, command string
		gaps           int
	}{
		"names command and every domain through a helper": {"TestProof", "the-command", 0},
		"another test in the file names the command":      {"TestOther", "the-command", 3},
		"literal without a wrong-key assertion":           {"TestNoAssertion", "the-command", 3},
		"missing proof":                                   {"TestAbsent", "the-command", 1},
	} {
		t.Run(name, func(t *testing.T) {
			if got := pkg.proofGapsFor(test.proof, test.command, domains); len(got) < test.gaps || (test.gaps == 0 && len(got) != 0) {
				t.Errorf("gaps = %v, want %d", got, test.gaps)
			}
		})
	}
}

// commandPackage is the parsed command package: production files and test
// files apart.
type commandPackage struct {
	sources, tests []*ast.File
}

func parseCommandPackage(t *testing.T) commandPackage {
	t.Helper()
	names, err := filepath.Glob("*.go")
	if err != nil || len(names) == 0 {
		t.Fatal("cannot list the command package")
	}
	var pkg commandPackage
	for _, name := range names {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, "_test.go") {
			pkg.tests = append(pkg.tests, file)
		} else {
			pkg.sources = append(pkg.sources, file)
		}
	}
	return pkg
}

func parseSyntheticFunc(t *testing.T, source, name string) *ast.FuncDecl {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "synthetic.go", source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == name {
			return fn
		}
	}
	t.Fatalf("synthetic function %s not found", name)
	return nil
}

// stringConstants collects every string constant declared in the files,
// package level or local, by name.
func stringConstants(files ...[]*ast.File) map[string]string {
	constants := maps.Clone(externalStringConstants)
	for _, set := range files {
		for _, file := range set {
			ast.Inspect(file, func(node ast.Node) bool {
				value, ok := node.(*ast.ValueSpec)
				if !ok {
					return true
				}
				for i, name := range value.Names {
					if i < len(value.Values) {
						if literal, ok := value.Values[i].(*ast.BasicLit); ok && literal.Kind == token.STRING {
							if text, err := strconv.Unquote(literal.Value); err == nil {
								constants[name.Name] = text
							}
						}
					}
				}
				return true
			})
		}
	}
	return constants
}

// proofGaps checks the named proof test against one subcommand and the key
// domains it must refuse.
func (pkg commandPackage) proofGaps(proof, command string, domains []string) []string {
	settings := map[string]string{}
	for _, domain := range domains {
		settings[domain] = keyDomainSettings[domain]
	}
	return pkg.proofGapsFor(proof, command, settings)
}

func (pkg commandPackage) proofGapsFor(proof, command string, settings map[string]string) []string {
	constants := stringConstants(pkg.sources, pkg.tests)
	funcs := map[string]*ast.FuncDecl{}
	for _, file := range pkg.tests {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
				funcs[fn.Name.Name] = fn
			}
		}
	}
	if funcs[proof] == nil {
		return []string{fmt.Sprintf("names missing proof %s", proof)}
	}
	// Everything the proof can reach: itself and the test helpers it calls.
	named := map[string]bool{}
	asserts := false
	reached := map[string]bool{}
	queue := []string{proof}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if reached[name] {
			continue
		}
		reached[name] = true
		// A key named only to set up a fixture (a map key or an index) is not a
		// wrong-key refusal.
		setup := map[ast.Node]bool{}
		ast.Inspect(funcs[name].Body, func(node ast.Node) bool {
			var key ast.Expr
			switch node := node.(type) {
			case *ast.IndexExpr:
				key = node.Index
			case *ast.KeyValueExpr:
				key = node.Key
			}
			if key != nil {
				ast.Inspect(key, func(inner ast.Node) bool {
					setup[inner] = true
					return true
				})
			}
			return true
		})
		ast.Inspect(funcs[name].Body, func(node ast.Node) bool {
			if setup[node] {
				return true
			}
			switch node := node.(type) {
			case *ast.BasicLit:
				if node.Kind == token.STRING {
					if text, err := strconv.Unquote(node.Value); err == nil {
						named[text] = true
					}
				}
			case *ast.Ident:
				if text, ok := constants[node.Name]; ok {
					named[text] = true
				}
				if node.Name == "CauseConfigStoredKey" || node.Name == "assertRecoveryWrongKey" {
					asserts = true
				}
			case *ast.SelectorExpr:
				if text, ok := constants[node.Sel.Name]; ok {
					named[text] = true
				}
				if node.Sel.Name == "CauseConfigStoredKey" {
					asserts = true
				}
			case *ast.CallExpr:
				if id, ok := node.Fun.(*ast.Ident); ok && funcs[id.Name] != nil {
					queue = append(queue, id.Name)
				}
			}
			return true
		})
	}
	var gaps []string
	if command != "" && !named[command] {
		gaps = append(gaps, fmt.Sprintf("proof %s never names that subcommand", proof))
	}
	if !asserts {
		gaps = append(gaps, fmt.Sprintf("proof %s never asserts the stored-key refusal", proof))
	}
	for domain, setting := range settings {
		if !named[setting] {
			gaps = append(gaps, fmt.Sprintf("proof %s never refuses a wrong %s (%s)", proof, domain, setting))
		}
	}
	slices.Sort(gaps)
	return gaps
}

// dispatchedCommands reads the run dispatcher, resolving package string
// constants, plus the serving start.
func dispatchedCommands(t *testing.T, pkg commandPackage) map[string]bool {
	t.Helper()
	var dispatcher *ast.FuncDecl
	for _, file := range pkg.sources {
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "run" {
				dispatcher = fn
			}
		}
	}
	if dispatcher == nil {
		t.Fatal("run dispatcher not found")
	}
	commands, err := commandsFromRun(dispatcher, stringConstants(pkg.sources))
	if err != nil {
		t.Fatal(err)
	}
	if !callsAny(dispatcher.Body, "runServer") {
		t.Fatal("run no longer starts the server")
	}
	commands[""] = true
	if len(commands) < 10 {
		t.Fatal("dispatcher parse found too few subcommands")
	}
	return commands
}

// commandsFromRun reads every way run can name the subcommand: an
// arguments[0] comparison in either order, a switch on it, and the same two
// through a variable assigned from it. An expression it cannot read is an
// error, so a new form fails the guard instead of slipping past it.
func commandsFromRun(dispatcher *ast.FuncDecl, constants map[string]string) (map[string]bool, error) {
	aliases := map[string]bool{}
	ast.Inspect(dispatcher.Body, func(node ast.Node) bool {
		if assign, ok := node.(*ast.AssignStmt); ok && len(assign.Lhs) == len(assign.Rhs) {
			for i, rhs := range assign.Rhs {
				if id, ok := assign.Lhs[i].(*ast.Ident); ok && isFirstArgument(rhs, nil) {
					aliases[id.Name] = true
				}
			}
		}
		return true
	})
	commands := map[string]bool{}
	var failure error
	add := func(expr ast.Expr) {
		var name string
		switch value := expr.(type) {
		case *ast.BasicLit:
			text, err := strconv.Unquote(value.Value)
			if err != nil || value.Kind != token.STRING {
				failure = fmt.Errorf("unreadable subcommand %s", value.Value)
				return
			}
			name = text
		case *ast.Ident:
			text, ok := constants[value.Name]
			if !ok {
				failure = fmt.Errorf("subcommand constant %s is not a package string constant", value.Name)
				return
			}
			name = text
		default:
			failure = fmt.Errorf("run compares arguments[0] with an expression this guard cannot read")
			return
		}
		commands[name] = true
	}
	ast.Inspect(dispatcher.Body, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.BinaryExpr:
			if node.Op != token.EQL {
				return true
			}
			switch {
			case isFirstArgument(node.X, aliases):
				add(node.Y)
			case isFirstArgument(node.Y, aliases):
				add(node.X)
			}
		case *ast.SwitchStmt:
			if node.Tag == nil || !isFirstArgument(node.Tag, aliases) {
				return true
			}
			for _, clause := range node.Body.List {
				if clause, ok := clause.(*ast.CaseClause); ok {
					for _, expr := range clause.List {
						add(expr)
					}
				}
			}
		}
		return true
	})
	return commands, failure
}

// isFirstArgument reports whether expr is arguments[0] or an alias of it.
func isFirstArgument(expr ast.Expr, aliases map[string]bool) bool {
	if id, ok := expr.(*ast.Ident); ok {
		return aliases[id.Name]
	}
	index, ok := expr.(*ast.IndexExpr)
	if !ok {
		return false
	}
	name, ok := index.X.(*ast.Ident)
	literal, isLiteral := index.Index.(*ast.BasicLit)
	return ok && name.Name == "arguments" && isLiteral && literal.Value == "0"
}

// poolUseBeforeKeyCheck returns a finding when fn touches a pool it opened
// before its first durable key check. Read-only probes are allowed first, and
// a check inside the call that uses the pool (a transaction closure) counts as
// first.
func poolUseBeforeKeyCheck(fn *ast.FuncDecl) string {
	pools := map[string]token.Pos{}
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		assign, ok := node.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 || len(assign.Lhs) == 0 {
			return true
		}
		if call, ok := assign.Rhs[0].(*ast.CallExpr); ok && calleeName(call) == "openPool" {
			if id, ok := assign.Lhs[0].(*ast.Ident); ok {
				pools[id.Name] = assign.End()
			}
		}
		return true
	})
	var checks []*ast.CallExpr
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok && slices.Contains(instanceKeyChecks, calleeName(call)) {
			checks = append(checks, call)
		}
		return true
	})
	if len(pools) == 0 || len(checks) == 0 {
		return ""
	}
	first := checks[0]
	for _, check := range checks {
		if check.Pos() < first.Pos() {
			first = check
		}
	}
	for name, opened := range pools {
		if first.Pos() < opened {
			return "checks durable keys before it opens pool " + name
		}
	}
	finding := ""
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || finding != "" {
			return finding == ""
		}
		callee := calleeName(call)
		if callee == "openPool" || slices.Contains(instanceKeyChecks, callee) || slices.Contains(readOnlyBeforeKeyCheck, callee) {
			return true
		}
		if call.Pos() < first.Pos() && (call.Pos() > first.Pos() || first.Pos() >= call.End()) && usesAny(call, pools) {
			finding = "uses its pool in " + callee + " before the durable key check"
		}
		return true
	})
	return finding
}

// usesAny reports whether the call names a pool as its receiver or argument.
func usesAny(call *ast.CallExpr, pools map[string]token.Pos) bool {
	operands := slices.Clone(call.Args)
	if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
		operands = append(operands, selector.X)
	}
	for _, operand := range operands {
		if id, ok := operand.(*ast.Ident); ok {
			if _, isPool := pools[id.Name]; isPool {
				return true
			}
		}
	}
	return false
}

func calleeName(call *ast.CallExpr) string {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		return fun.Sel.Name
	}
	return ""
}

func callsAny(node ast.Node, names ...string) bool {
	found := false
	ast.Inspect(node, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok && slices.Contains(names, calleeName(call)) {
			found = true
		}
		return !found
	})
	return found
}
