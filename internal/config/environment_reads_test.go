package config_test

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

const modulePath = "github.com/m7kni/brewmdm-control-plane/"

// environmentReaders lists every file of the shipped Go trees (api, cmd, db
// and internal) that may name a function of package os or syscall that reads
// the environment, with each permitted use. A key argument must resolve to
// constants; os.LookupEnv itself may only be handed to the named loader.
var environmentReaders = map[string][]string{
	"cmd/brewmdm-mdm-assets/main.go": {
		"loadConfiguration(os.LookupEnv)",
		`os.Getenv("BREWMDM_DEPLOYMENT_ENVIRONMENT")`,
		`os.Getenv("BREWMDM_RELEASE_VERSION")`,
	},
	"cmd/brewmdm-mdm-deny/main.go":                 {`os.Getenv("BREWMDM_MDM_DENY_ADDR")`},
	"cmd/brewmdmd/copy_packages.go":                {"internal/config.LoadOperational(os.LookupEnv)"},
	"cmd/brewmdmd/display_name_report.go":          {"internal/config.LoadOperational(os.LookupEnv)"},
	"cmd/brewmdmd/instance_keys.go":                {"internal/config.LoadOptionalMailQuotaKey(os.LookupEnv)"},
	"cmd/brewmdmd/main.go":                         {"loadServingConfiguration(os.LookupEnv)", `os.Getenv("BREWMDM_DEPLOYMENT_ENVIRONMENT")`},
	"cmd/brewmdmd/mdm_ade.go":                      {"internal/config.LoadOperational(os.LookupEnv)"},
	"cmd/brewmdmd/mdm_ade_sync.go":                 {"internal/config.LoadOperational(os.LookupEnv)"},
	"cmd/brewmdmd/mdm_import.go":                   {"internal/config.LoadOperational(os.LookupEnv)"},
	"cmd/brewmdmd/mdm_operator.go":                 {"internal/config.LoadOperational(os.LookupEnv)"},
	"cmd/brewmdmd/nested_key_report.go":            {"internal/config.LoadOperational(os.LookupEnv)"},
	"cmd/brewmdmd/oidc_config.go":                  {"internal/config.LoadOperational(os.LookupEnv)", "internal/config.LoadServingOIDCTrust(os.LookupEnv)", "internal/config.RefuseRetiredHumanAuthentication(os.LookupEnv)", "internal/config.LoadMailQuotaKey(os.LookupEnv)"},
	"cmd/brewmdmd/recovery_check.go":               {"loadServingConfiguration(os.LookupEnv)"},
	"cmd/brewmdmd/user_display_name_report.go":     {"internal/config.LoadOperational(os.LookupEnv)"},
	"internal/mdm/machineinfo/fixture_verifier.go": {"os.Getenv(FixtureClockVariable)"},
	"internal/obs/bootstrap.go":                    {"os.LookupEnv(key)"},
	"internal/obs/resource.go":                     {`os.Getenv("OTEL_RESOURCE_ATTRIBUTES")`, `os.Getenv("OTEL_SERVICE_NAME")`},
	"internal/obs/telemetry.go":                    {"os.LookupEnv(name)"},
}

// environmentLoaders are the packages that receive the lookup from a reader.
// environmentHandovers are the only calls that pass it to another package.
var (
	environmentLoaders   = []string{"internal/config", "internal/mdm/capture"}
	environmentHandovers = []string{"internal/mdm/capture.LoadSettings"}
	environmentRoots     = []string{"api", "cmd", "db", "internal"}
	environmentFunctions = []string{"Getenv", "LookupEnv", "Environ", "ExpandEnv"}
	environmentPackages  = []string{"os", "syscall", "golang.org/x/sys/unix"}
)

// cgoSource is the one file that may use cgo, which could call getenv.
const cgoSource = "internal/fleetclient/export_trust_darwin.go"

// environmentReads is what the shipped Go source reads from the environment.
type environmentReads struct {
	files    map[string][]string // key to the files that supply it to a reader
	values   map[string][]string // the part of files whose value is used, not only its presence
	at       map[string]readSites
	problems []string
}

// readSites are the reads of one key: source position to "file function".
type readSites map[string]string

// problem records a problem once: a file in several build variants is scanned
// in each of them.
func (reads *environmentReads) problem(format string, arguments ...any) {
	if problem := fmt.Sprintf(format, arguments...); !slices.Contains(reads.problems, problem) {
		reads.problems = append(reads.problems, problem)
	}
}

func (reads *environmentReads) add(key, file string, presenceOnly bool) {
	if !slices.Contains(reads.files[key], file) {
		reads.files[key] = append(reads.files[key], file)
	}
	if !presenceOnly && !slices.Contains(reads.values[key], file) {
		reads.values[key] = append(reads.values[key], file)
	}
}

// scanEnvironmentReads parses the shipped Go trees, test files aside and
// whatever their build tags, and resolves every environment read it finds to
// its keys. It matches syntax and types inside each reading package, not text,
// so a key needs no particular prefix, case or spelling. It does not see reads
// made by imported modules or by a child process.
func scanEnvironmentReads(repo fs.FS) (environmentReads, error) {
	reads := environmentReads{files: map[string][]string{}, values: map[string][]string{}, at: map[string]readSites{}}
	sources := map[string]map[string][]byte{}
	for _, directory := range environmentLoaders {
		sources[directory] = map[string][]byte{}
	}
	for name := range environmentReaders {
		sources[path.Dir(name)] = map[string][]byte{}
	}
	for _, root := range environmentRoots {
		err := fs.WalkDir(repo, root, func(name string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			source, err := fs.ReadFile(repo, name)
			if err != nil {
				return err
			}
			if err := reads.scanImports(name, source); err != nil {
				return err
			}
			if files, ok := sources[path.Dir(name)]; ok {
				files[name] = source
				return nil
			}
			return reads.scanOther(name, source)
		})
		if err != nil {
			return reads, err
		}
	}
	used := map[string]bool{}
	for directory, files := range sources {
		variants, err := buildVariants(directory, files)
		if err != nil {
			return reads, err
		}
		for _, variant := range variants {
			p, err := loadReaderPackage(directory, variant)
			if err != nil {
				return reads, err
			}
			p.scanDeclarations(&reads)
			for _, file := range p.files {
				p.scanFile(file, &reads, used)
			}
			p.scanLookups(&reads)
		}
	}
	for name, permitted := range environmentReaders {
		for _, use := range permitted {
			if !used[name+" "+use] {
				reads.problem("%s no longer contains %s: remove it from environmentReaders", name, use)
			}
		}
	}
	return reads, nil
}

// scanImports refuses an import of a package of this repository outside the
// scanned trees: shipped code there would read the environment unseen.
func (reads *environmentReads) scanImports(name string, source []byte) error {
	file, err := parser.ParseFile(token.NewFileSet(), name, source, parser.ImportsOnly)
	if err != nil {
		return err
	}
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return err
		}
		inside, ours := strings.CutPrefix(imported+"/", modulePath)
		root, _, _ := strings.Cut(inside, "/")
		if ours && !slices.Contains(environmentRoots, root) {
			reads.problem("%s imports %s, which the environment check does not scan", name, imported)
		}
	}
	return nil
}

// buildVariants splits a package's files into the sets its //go:build lines can
// select, one for each combination of the tags they name. A constant with one
// value per variant is then checked with every value, and not with whichever
// file was read first. File name suffixes such as _linux.go are not split:
// scanDeclarations refuses a name two such files both declare.
func buildVariants(directory string, sources map[string][]byte) ([]map[string][]byte, error) {
	expressions := map[string]constraint.Expr{}
	var tags []string
	for name, source := range sources {
		file, err := parser.ParseFile(token.NewFileSet(), name, source, parser.ParseComments|parser.PackageClauseOnly)
		if err != nil {
			return nil, err
		}
		for _, group := range file.Comments {
			for _, comment := range group.List {
				if comment.Pos() > file.Package || !constraint.IsGoBuild(comment.Text) {
					continue
				}
				expression, err := constraint.Parse(comment.Text)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", name, err)
				}
				expressions[name] = expression
				expression.Eval(func(tag string) bool { // Eval visits every tag.
					if !slices.Contains(tags, tag) {
						tags = append(tags, tag)
					}
					return true
				})
			}
		}
	}
	if len(tags) > 6 {
		return nil, fmt.Errorf("%s uses %d build tags, too many to check every variant", directory, len(tags))
	}
	var variants []map[string][]byte
	combinations := 1 << len(tags)
	for selected := range combinations {
		variant := map[string][]byte{}
		for name, source := range sources {
			expression, constrained := expressions[name]
			if !constrained || expression.Eval(func(tag string) bool { return selected&(1<<slices.Index(tags, tag)) != 0 }) {
				variant[name] = source
			}
		}
		variants = append(variants, variant)
	}
	return variants, nil
}

// scanOther refuses any environment access in a file outside the reading
// packages. The text test only skips files that cannot contain one: Go has no
// second spelling of an identifier.
func (reads *environmentReads) scanOther(name string, source []byte) error {
	text := string(source)
	if !slices.ContainsFunc([]string{"Getenv", "LookupEnv", "Environ", "ExpandEnv", "go:linkname", "\"C\"", "`C`", "/environ"}, func(mention string) bool {
		return strings.Contains(text, mention)
	}) {
		return nil
	}
	file, err := parser.ParseFile(token.NewFileSet(), name, source, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	reads.scanForbidden(name, file)
	imports := importNames(file)
	ast.Inspect(file, func(node ast.Node) bool {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok || !slices.Contains(environmentFunctions, selector.Sel.Name) {
			return true
		}
		imported := ""
		if identifier, ok := selector.X.(*ast.Ident); ok {
			imported = imports[identifier.Name]
		}
		if selector.Sel.Name == "Environ" || slices.Contains(environmentPackages, imported) {
			reads.problem("%s reads the environment outside the allowed readers: %s", name, types.ExprString(selector))
		}
		return true
	})
	return nil
}

// scanForbidden refuses the routes to the environment that name no function
// the scan could match.
func (reads *environmentReads) scanForbidden(name string, file *ast.File) {
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			reads.problem("%s has an unreadable import %s", name, spec.Path.Value)
			continue
		}
		if imported == "C" && name != cgoSource {
			reads.problem("%s uses cgo, which can read the environment", name)
		}
		if spec.Name != nil && spec.Name.Name == "." && slices.Contains(environmentPackages, imported) {
			reads.problem("%s imports %s into its own scope, which hides environment reads", name, imported)
		}
	}
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, "//go:linkname") {
				reads.problem("%s uses go:linkname, which can reach the environment", name)
			}
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if literal, ok := node.(*ast.BasicLit); ok && literal.Kind == token.STRING {
			if value, err := strconv.Unquote(literal.Value); err == nil && strings.HasSuffix(value, "/environ") {
				reads.problem("%s names a process environment file: %s", name, literal.Value)
			}
		}
		return true
	})
}

func importNames(file *ast.File) map[string]string {
	names := map[string]string{}
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(imported)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names[name] = imported
	}
	return names
}

// readerPackage is one reading package, type-checked on its own: imports stay
// unresolved, which leaves every constant, variable and function declared in
// the package known.
type readerPackage struct {
	fset    *token.FileSet
	files   []*ast.File
	info    *types.Info
	parents map[ast.Node]ast.Node
	uses    map[types.Object][]*ast.Ident
	params  map[types.Object]parameter
	ranges  map[types.Object]ast.Expr // range value variable to the ranged expression
	defined map[types.Object]ast.Expr // variable to its one defining expression
	written map[types.Object]bool     // assigned again, or its address taken
}

type parameter struct {
	function types.Object
	index    int
	variadic bool
}

type noImports struct{}

func (noImports) Import(string) (*types.Package, error) {
	return nil, errors.New("imports stay unresolved")
}

func loadReaderPackage(directory string, sources map[string][]byte) (*readerPackage, error) {
	p := &readerPackage{
		fset:    token.NewFileSet(),
		info:    &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}},
		parents: map[ast.Node]ast.Node{},
		uses:    map[types.Object][]*ast.Ident{},
		params:  map[types.Object]parameter{},
		ranges:  map[types.Object]ast.Expr{},
		defined: map[types.Object]ast.Expr{},
		written: map[types.Object]bool{},
	}
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		file, err := parser.ParseFile(p.fset, name, sources[name], parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		p.files = append(p.files, file)
	}
	checker := types.Config{Importer: noImports{}, Error: func(error) {}, FakeImportC: true}
	_, _ = checker.Check(directory, p.fset, p.files, p.info) // Unresolved imports are expected.
	for identifier, object := range p.info.Uses {
		p.uses[object] = append(p.uses[object], identifier)
	}
	for _, file := range p.files {
		var stack []ast.Node
		ast.Inspect(file, func(node ast.Node) bool {
			if node == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			if len(stack) > 0 {
				p.parents[node] = stack[len(stack)-1]
			}
			stack = append(stack, node)
			return true
		})
		ast.Inspect(file, func(node ast.Node) bool {
			p.index(node)
			return true
		})
	}
	return p, nil
}

func (p *readerPackage) index(node ast.Node) {
	switch node := node.(type) {
	case *ast.FuncDecl:
		p.addParameters(node.Type, p.info.Defs[node.Name])
	case *ast.FuncLit:
		var function types.Object
		if assign, ok := p.parents[node].(*ast.AssignStmt); ok && len(assign.Lhs) == len(assign.Rhs) {
			for i, right := range assign.Rhs {
				if name, ok := assign.Lhs[i].(*ast.Ident); ok && right == ast.Expr(node) {
					function = p.info.Defs[name]
				}
			}
		}
		p.addParameters(node.Type, function)
	case *ast.RangeStmt:
		if name, ok := node.Value.(*ast.Ident); ok && p.info.Defs[name] != nil {
			p.ranges[p.info.Defs[name]] = node.X
		} else {
			p.markWritten(node.Value)
		}
		if node.Tok == token.ASSIGN {
			p.markWritten(node.Key)
		}
	case *ast.AssignStmt:
		for i, left := range node.Lhs {
			if name, ok := left.(*ast.Ident); ok && node.Tok == token.DEFINE && p.info.Defs[name] != nil {
				if len(node.Lhs) == len(node.Rhs) {
					p.defined[p.info.Defs[name]] = node.Rhs[i]
				}
				continue
			}
			p.markWritten(left)
		}
	case *ast.ValueSpec:
		for i, name := range node.Names {
			if object := p.info.Defs[name]; object != nil && len(node.Names) == len(node.Values) {
				p.defined[object] = node.Values[i]
			}
		}
	case *ast.IncDecStmt:
		p.markWritten(node.X)
	case *ast.UnaryExpr:
		if node.Op == token.AND {
			p.markWritten(node.X)
		}
	}
}

func (p *readerPackage) addParameters(signature *ast.FuncType, function types.Object) {
	index := 0
	for _, field := range signature.Params.List {
		_, variadic := field.Type.(*ast.Ellipsis)
		for _, name := range field.Names {
			if object := p.info.Defs[name]; object != nil {
				p.params[object] = parameter{function: function, index: index, variadic: variadic}
			}
			index++
		}
		if len(field.Names) == 0 {
			index++
		}
	}
}

// markWritten records a write to the variable at the root of an expression. A
// write through an explicit pointer does not change the variable itself, and
// taking its address is a write already.
func (p *readerPackage) markWritten(expression ast.Expr) {
	for {
		switch node := expression.(type) {
		case *ast.Ident:
			if object := p.info.Uses[node]; object != nil {
				p.written[object] = true
			}
			return
		case *ast.ParenExpr:
			expression = node.X
		case *ast.SelectorExpr:
			expression = node.X
		case *ast.IndexExpr:
			expression = node.X
		case *ast.SliceExpr:
			expression = node.X
		default:
			return
		}
	}
}

// scanDeclarations refuses two declarations of one name, or two package names,
// in one build variant. The type checker keeps only one of them, so a key could
// resolve to the value that is not the shipped one.
func (p *readerPackage) scanDeclarations(reads *environmentReads) {
	first := map[string]string{}
	declare := func(name *ast.Ident, scope string) {
		if name.Name == "_" || (name.Name == "init" && scope == "") {
			return
		}
		file := p.fileName(name)
		if earlier, found := first[scope+name.Name]; found {
			reads.problem("%s and %s both declare %s in one build variant", earlier, file, scope+name.Name)
			return
		}
		first[scope+name.Name] = file
	}
	for _, file := range p.files {
		if file.Name.Name != p.files[0].Name.Name {
			reads.problem("%s and %s mix packages %s and %s in one build variant", p.fileName(p.files[0]), p.fileName(file), p.files[0].Name.Name, file.Name.Name)
		}
		for _, declaration := range file.Decls {
			switch declaration := declaration.(type) {
			case *ast.FuncDecl:
				scope := ""
				if declaration.Recv != nil && len(declaration.Recv.List) == 1 {
					receiver, _, _ := strings.Cut(strings.TrimPrefix(types.ExprString(declaration.Recv.List[0].Type), "*"), "[")
					scope = receiver + "."
				}
				declare(declaration.Name, scope)
			case *ast.GenDecl:
				for _, spec := range declaration.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						declare(spec.Name, "")
					case *ast.ValueSpec:
						for _, name := range spec.Names {
							declare(name, "")
						}
					}
				}
			}
		}
	}
}

// functionName names the declared function that contains a node.
func (p *readerPackage) functionName(node ast.Node) string {
	for ; node != nil; node = p.parents[node] {
		if function, ok := node.(*ast.FuncDecl); ok {
			return function.Name.Name
		}
	}
	return "(package level)"
}

func (p *readerPackage) fileName(node ast.Node) string {
	return p.fset.Position(node.Pos()).Filename
}

// importPath returns the import path a package name refers to, or "".
func (p *readerPackage) importPath(expression ast.Expr) string {
	identifier, ok := expression.(*ast.Ident)
	if !ok {
		return ""
	}
	if object := p.info.Uses[identifier]; object != nil {
		if name, ok := object.(*types.PkgName); ok {
			return name.Imported().Path()
		}
		return ""
	}
	// The checker skipped this expression: fall back to the file's imports.
	for node := ast.Node(identifier); node != nil; node = p.parents[node] {
		if file, ok := node.(*ast.File); ok {
			return importNames(file)[identifier.Name]
		}
	}
	return ""
}

// qualified names a called function, with its repository package path.
func (p *readerPackage) qualified(function ast.Expr) string {
	if selector, ok := function.(*ast.SelectorExpr); ok {
		if imported := p.importPath(selector.X); imported != "" {
			return strings.TrimPrefix(imported, modulePath) + "." + selector.Sel.Name
		}
	}
	return types.ExprString(function)
}

// scanFile checks one file's own use of the environment functions.
func (p *readerPackage) scanFile(file *ast.File, reads *environmentReads, used map[string]bool) {
	name := p.fileName(file)
	reads.scanForbidden(name, file)
	ast.Inspect(file, func(node ast.Node) bool {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok || !slices.Contains(environmentFunctions, selector.Sel.Name) {
			return true
		}
		if !slices.Contains(environmentPackages, p.importPath(selector.X)) {
			if selector.Sel.Name == "Environ" {
				reads.problem("%s reads the environment outside the allowed readers: %s", name, types.ExprString(selector))
			}
			return true
		}
		use := types.ExprString(selector) + " as a value"
		call, isCall := p.parents[selector].(*ast.CallExpr)
		if isCall && call.Fun == ast.Expr(selector) {
			use = types.ExprString(call)
			p.read(call, reads)
		} else if isCall {
			use = p.qualified(call.Fun) + "(" + types.ExprString(selector) + ")"
		}
		if !slices.Contains(environmentReaders[name], use) {
			reads.problem("%s reads the environment outside the allowed readers: %s", name, use)
		}
		used[name+" "+use] = true
		return true
	})
}

// scanLookups checks every use of a value shaped like os.LookupEnv: it is
// called with keys that resolve to constants, compared with nil, or handed to
// a function the scan also covers. Anything else could hide a read.
func (p *readerPackage) scanLookups(reads *environmentReads) {
	for identifier, object := range p.info.Uses {
		variable, ok := object.(*types.Var)
		if !ok || !isEnvironmentLookup(variable.Type()) {
			continue
		}
		switch parent := p.parents[identifier].(type) {
		case *ast.CallExpr:
			if parent.Fun == ast.Expr(identifier) {
				p.read(parent, reads)
				continue
			}
			if p.receivesLookup(parent, identifier) {
				continue
			}
		case *ast.BinaryExpr:
			if parent.Op == token.EQL || parent.Op == token.NEQ {
				continue // A function compares only with nil.
			}
		}
		reads.problem("%s hands the environment lookup %s to code the check does not cover", p.fileName(identifier), identifier.Name)
	}
}

func isEnvironmentLookup(declared types.Type) bool {
	signature, ok := declared.Underlying().(*types.Signature)
	if !ok || signature.Params().Len() != 1 || signature.Results().Len() != 2 {
		return false
	}
	return types.Identical(signature.Params().At(0).Type(), types.Typ[types.String]) &&
		types.Identical(signature.Results().At(0).Type(), types.Typ[types.String]) &&
		types.Identical(signature.Results().At(1).Type(), types.Typ[types.Bool])
}

// receivesLookup reports whether a call may take the lookup: a function of the
// same package whose parameter is itself a lookup, or a listed handover.
func (p *readerPackage) receivesLookup(call *ast.CallExpr, argument *ast.Ident) bool {
	if name, ok := call.Fun.(*ast.Ident); ok {
		function, ok := p.info.Uses[name].(*types.Func)
		if !ok {
			return false
		}
		parameters := function.Type().(*types.Signature).Params()
		index := slices.Index(call.Args, ast.Expr(argument))
		return index >= 0 && index < parameters.Len() && isEnvironmentLookup(parameters.At(index).Type())
	}
	return slices.Contains(environmentHandovers, p.qualified(call.Fun))
}

// read resolves the key of one environment read.
func (p *readerPackage) read(call *ast.CallExpr, reads *environmentReads) {
	if len(call.Args) != 1 {
		reads.problem("%s: %s does not name one key", p.fileName(call), types.ExprString(call))
		return
	}
	keys, err := p.constants(call.Args[0], nil)
	if err != nil {
		reads.problem("%s: %s: %v", p.fileName(call), types.ExprString(call), err)
		return
	}
	presenceOnly := false
	if assign, ok := p.parents[call].(*ast.AssignStmt); ok && len(assign.Lhs) == 2 && len(assign.Rhs) == 1 {
		value, isName := assign.Lhs[0].(*ast.Ident)
		presenceOnly = isName && value.Name == "_"
	}
	for _, key := range keys {
		name := constant.StringVal(p.info.Types[key].Value)
		reads.add(name, p.fileName(key), presenceOnly)
		if reads.at[name] == nil {
			reads.at[name] = readSites{}
		}
		reads.at[name][p.fset.Position(call.Pos()).String()] = p.fileName(call) + " " + p.functionName(call)
	}
}

// constants resolves a key expression to the constant expressions it can be,
// following range variables, single definitions and parameters of unexported
// functions back to their callers. Anything it cannot follow is an error.
func (p *readerPackage) constants(expression ast.Expr, seen []types.Object) ([]ast.Expr, error) {
	if value := p.info.Types[expression].Value; value != nil && value.Kind() == constant.String {
		return []ast.Expr{expression}, nil
	}
	switch node := expression.(type) {
	case *ast.ParenExpr:
		return p.constants(node.X, seen)
	case *ast.CallExpr: // a conversion such as string(key)
		if p.info.Types[node.Fun].IsType() && len(node.Args) == 1 {
			return p.constants(node.Args[0], seen)
		}
	case *ast.IndexExpr:
		return p.elements(node.X, "", seen)
	case *ast.SelectorExpr: // a field of a ranged struct
		if name, ok := node.X.(*ast.Ident); ok {
			object := p.info.Uses[name]
			if ranged, ok := p.ranges[object]; ok && !p.written[object] {
				return p.elements(ranged, node.Sel.Name, seen)
			}
		}
	case *ast.Ident:
		object := p.info.Uses[node]
		if object == nil || p.written[object] {
			break
		}
		if isExportedVariable(object) {
			return nil, fmt.Errorf("%s is exported, so another package can change it", node.Name)
		}
		if ranged, ok := p.ranges[object]; ok {
			return p.elements(ranged, "", seen)
		}
		if parameter, ok := p.params[object]; ok {
			return p.arguments(object, parameter, seen)
		}
		if definition, ok := p.defined[object]; ok {
			return p.constants(definition, seen)
		}
	}
	return nil, fmt.Errorf("%s is not a constant key", types.ExprString(expression))
}

// isExportedVariable reports whether other packages can assign a variable: its
// writes are then outside the package the check reads.
func isExportedVariable(object types.Object) bool {
	variable, ok := object.(*types.Var)
	return ok && variable.Exported() && variable.Pkg() != nil && variable.Parent() == variable.Pkg().Scope()
}

// elements resolves the elements of a list of keys, or one field of each.
func (p *readerPackage) elements(expression ast.Expr, field string, seen []types.Object) ([]ast.Expr, error) {
	switch node := expression.(type) {
	case *ast.ParenExpr:
		return p.elements(node.X, field, seen)
	case *ast.SliceExpr:
		return p.elements(node.X, field, seen)
	case *ast.CompositeLit:
		var keys []ast.Expr
		for _, element := range node.Elts {
			if pair, ok := element.(*ast.KeyValueExpr); ok {
				element = pair.Value
			}
			if field != "" {
				element = p.structField(element, field)
			}
			if element == nil {
				return nil, fmt.Errorf("an element has no %s", field)
			}
			found, err := p.constants(element, seen)
			if err != nil {
				return nil, err
			}
			keys = append(keys, found...)
		}
		return keys, nil
	case *ast.Ident:
		object := p.info.Uses[node]
		if object == nil || p.written[object] {
			break
		}
		if isExportedVariable(object) {
			return nil, fmt.Errorf("%s is exported, so another package can change it", node.Name)
		}
		for _, use := range p.uses[object] {
			if !p.readOnlyUse(use) {
				return nil, fmt.Errorf("%s may be changed elsewhere", node.Name)
			}
		}
		if definition, ok := p.defined[object]; ok {
			return p.elements(definition, field, seen)
		}
		if parameter, ok := p.params[object]; ok && parameter.variadic && field == "" {
			return p.arguments(object, parameter, seen)
		}
	}
	return nil, fmt.Errorf("%s is not a constant list of keys", types.ExprString(expression))
}

// readOnlyUse reports whether a use of a list cannot change it: ranging over
// it or a slice of it, indexing it (a write to an element is markWritten's) or
// measuring it.
func (p *readerPackage) readOnlyUse(use *ast.Ident) bool {
	switch parent := p.parents[use].(type) {
	case *ast.RangeStmt:
		return parent.X == ast.Expr(use)
	case *ast.IndexExpr:
		return parent.X == ast.Expr(use)
	case *ast.SliceExpr:
		ranged, ok := p.parents[parent].(*ast.RangeStmt)
		return ok && ranged.X == ast.Expr(parent)
	case *ast.CallExpr:
		name, ok := parent.Fun.(*ast.Ident)
		if !ok {
			return false
		}
		_, builtin := p.info.Uses[name].(*types.Builtin)
		return builtin && name.Name == "len"
	}
	return false
}

func (p *readerPackage) structField(element ast.Expr, field string) ast.Expr {
	literal, ok := element.(*ast.CompositeLit)
	if !ok || p.info.Types[literal].Type == nil {
		return nil
	}
	structure, ok := p.info.Types[literal].Type.Underlying().(*types.Struct)
	if !ok {
		return nil
	}
	for i, value := range literal.Elts {
		if pair, ok := value.(*ast.KeyValueExpr); ok {
			if name, ok := pair.Key.(*ast.Ident); ok && name.Name == field {
				return pair.Value
			}
		} else if i < structure.NumFields() && structure.Field(i).Name() == field {
			return value
		}
	}
	return nil
}

// arguments resolves a key parameter to what every caller passes for it.
func (p *readerPackage) arguments(object types.Object, parameter parameter, seen []types.Object) ([]ast.Expr, error) {
	if slices.Contains(seen, object) {
		return nil, nil
	}
	seen = append(slices.Clone(seen), object)
	if parameter.function == nil || ast.IsExported(parameter.function.Name()) {
		return nil, fmt.Errorf("parameter %s has callers the check does not cover", object.Name())
	}
	var keys []ast.Expr
	for _, use := range p.uses[parameter.function] {
		call, ok := p.parents[use].(*ast.CallExpr)
		if !ok || call.Fun != ast.Expr(use) || call.Ellipsis.IsValid() || (len(call.Args) <= parameter.index && !parameter.variadic) {
			return nil, fmt.Errorf("%s is used in a way the check does not follow", parameter.function.Name())
		}
		passed := call.Args[min(parameter.index, len(call.Args)):]
		if !parameter.variadic {
			passed = passed[:1]
		}
		for _, argument := range passed {
			found, err := p.constants(argument, seen)
			if err != nil {
				return nil, err
			}
			keys = append(keys, found...)
		}
	}
	return keys, nil
}

// TestEnvironmentReadsCheckSeesEveryRoute puts one read at a time where the
// older text scan could not see it, or where no read belongs, and expects the
// check to name it. The loader packages are the repository's own source.
func TestEnvironmentReadsCheckSeesEveryRoute(t *testing.T) {
	t.Parallel()
	repo := openDocumentationRepository(t)
	loaders := fstest.MapFS{}
	for _, root := range environmentRoots {
		loaders[root+"/placeholder/placeholder.go"] = &fstest.MapFile{Data: []byte("package placeholder\n")}
	}
	for _, directory := range environmentLoaders {
		entries, err := fs.ReadDir(repo, directory)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if name := path.Join(directory, entry.Name()); strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
				source, err := fs.ReadFile(repo, name)
				if err != nil {
					t.Fatal(err)
				}
				loaders[name] = &fstest.MapFile{Data: source}
			}
		}
	}
	// Only the missing reader packages may be reported before a mutation.
	baseline, err := scanEnvironmentReads(loaders)
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range baseline.problems {
		if !strings.Contains(problem, "remove it from environmentReaders") {
			t.Errorf("the unchanged loaders are not clean: %s", problem)
		}
	}

	tree := func(changes map[string]string) fstest.MapFS {
		changed := fstest.MapFS{}
		for name, file := range loaders {
			changed[name] = file
		}
		for name, source := range changes {
			changed[name] = &fstest.MapFile{Data: []byte(source)}
		}
		return changed
	}
	// example is a file added to a package, and loader one added to the
	// configuration loader with the body of a function that has the lookup.
	example := func(directory, body string) map[string]string {
		return map[string]string{directory + "/example.go": "package " + path.Base(directory) + "\n\n" + body + "\n"}
	}
	loader := func(body string) map[string]string {
		return example("internal/config", "import \"strings\"\n\nfunc example(lookup LookupEnv) string {\n\tkey := strings.ToUpper(\"x\")\n"+body+"\n\treturn key\n}\n\nfunc change(keys []string) {}")
	}
	// within replaces text in one of the repository's own loader files.
	within := func(name, old, replacement string) map[string]string {
		source := string(loaders[name].Data)
		if strings.Count(source, old) != 1 {
			t.Fatalf("%s contains %q %d times, want once", name, old, strings.Count(source, old))
		}
		return map[string]string{name: strings.Replace(source, old, replacement, 1)}
	}
	documentedCadence := within("internal/config/config.go", `logLevel, err := loadLogLevel(lookup)`, `_, _ = migrationTimeout(lookup, "BREWMDM_AUDIT_EXAMPLE_PERIOD_SECONDS", 2*time.Minute)
	logLevel, err := loadLogLevel(lookup)`)
	documentedCadence["docs/operator-guide.md"] = "\n## Configuration reference\n\n`BREWMDM_AUDIT_EXAMPLE_PERIOD_SECONDS` controls the worker cadence.\n"
	const outside = "reads the environment outside the allowed readers"
	t.Run("offline recovery permits only inventoried reads", func(t *testing.T) {
		t.Parallel()
		const name = "cmd/brewmdmd/recovery_check.go"
		reads, err := scanEnvironmentReads(tree(map[string]string{name: `package main

import (
	"os"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func runRecoveryConfigCheck() {
	loadServingConfiguration(os.LookupEnv)
	_, _ = config.Load(os.LookupEnv)
}

func loadServingConfiguration(func(string) (string, bool)) {}
`}))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, problem := range reads.problems {
			if strings.HasPrefix(problem, name+" "+outside+": ") {
				got = append(got, problem)
			}
		}
		want := []string{name + " " + outside + ": internal/config.Load(os.LookupEnv)"}
		if !slices.Equal(got, want) {
			t.Fatalf("offline recovery reader problems = %q, want %q", got, want)
		}
	})
	for _, tc := range []struct {
		name    string
		changes map[string]string
		want    string
	}{
		{"key with no known prefix", loader(`_, _ = lookup("AUDIT_BATCH_LIMIT")`), "AUDIT_BATCH_LIMIT is read by internal/config/example.go but has no classification"},
		{"lower-case key", loader(`_, _ = lookup("brewmdm_batch_limit")`), "brewmdm_batch_limit is read by internal/config/example.go but has no classification"},
		{"constant concatenation", loader(`_, _ = lookup("BREW" + "MDM_EXAMPLE_LIMIT")`), "BREWMDM_EXAMPLE_LIMIT is read by internal/config/example.go but has no classification"},
		{"run-time concatenation", loader(`_, _ = lookup("BREWMDM_" + key)`), `"BREWMDM_" + key is not a constant key`},
		{"run-time key", loader(`_, _ = lookup(key)`), "strings.ToUpper(\"x\") is not a constant key"},
		{"reassigned key", loader(`name := "BREWMDM_HTTP_ADDR"; name = key; _, _ = lookup(name)`), "name is not a constant key"},
		{"key list changed elsewhere", loader(`keys := []string{"BREWMDM_HTTP_ADDR"}; change(keys); for _, name := range keys { _, _ = lookup(name) }`), "keys may be changed elsewhere"},
		{"key list element changed", loader(`keys := []string{"BREWMDM_HTTP_ADDR"}; keys[0] = key; for _, name := range keys { _, _ = lookup(name) }`), "keys is not a constant list of keys"},
		{"key added to an existing list", within("internal/config/config.go", `"BREWMDM_SPDX_TOOLS_JAR_PATH"} {`, `"BREWMDM_SPDX_TOOLS_JAR_PATH", "validator_limit"} {`), "validator_limit is read by internal/config/config.go but has no classification"},
		{"key added to an existing helper call", within("internal/config/config.go", `migrationTimeout(lookup, "BREWMDM_MIGRATION_LOCK_TIMEOUT_SECONDS", `, `migrationTimeout(lookup, "lock_timeout", `), "lock_timeout is read by internal/config/config.go but has no classification"},
		{"documented worker cadence in the operational loader", documentedCadence, "BREWMDM_AUDIT_EXAMPLE_PERIOD_SECONDS is read by internal/config/config.go but has no classification"},
		{"exported key helper", example("internal/config", `func Example(lookup LookupEnv, key string) { _, _ = lookup(key) }`), "parameter key has callers the check does not cover"},
		{"lookup kept in a variable", example("internal/config", "var kept LookupEnv\n\n"+`func example(lookup LookupEnv) { kept = lookup }`), "hands the environment lookup lookup"},
		{"lookup captured by another function value", loader(`read := lookup; _, _ = read("X")`), "hands the environment lookup lookup"},
		{"lookup passed as any", loader(`func(value any) {}(lookup)`), "hands the environment lookup lookup"},
		{"lookup handed to another package", example("internal/config", "import \"github.com/m7kni/brewmdm-control-plane/internal/httpapi\"\n\n"+`func example(lookup LookupEnv) { httpapi.Configure(lookup) }`), "hands the environment lookup lookup"},
		{"new reader under api", example("api", `import "os"`+"\n\n"+`var example = os.Getenv("EXAMPLE_LIMIT")`), "api/example.go " + outside},
		{"new reader under db", example("db/migrations", `import "syscall"`+"\n\n"+`func example() { _, _ = syscall.Getenv("EXAMPLE_LIMIT") }`), "db/migrations/example.go " + outside},
		{"renamed import", example("internal/httpapi", `import environment "os"`+"\n\n"+`var example, _ = environment.LookupEnv("EXAMPLE_LIMIT")`), "internal/httpapi/example.go " + outside},
		{"import into file scope", example("internal/httpapi", `import . "os"`+"\n\n"+`var example = Getenv("EXAMPLE_LIMIT")`), "imports os into its own scope"},
		{"whole environment", example("internal/httpapi", `import "os"`+"\n\n"+`var example = os.Environ()`), "internal/httpapi/example.go " + outside},
		{"a child command's environment", example("internal/httpapi", `import "os/exec"`+"\n\n"+`func example(command *exec.Cmd) []string { return command.Environ() }`), "internal/httpapi/example.go " + outside},
		{"function value", example("internal/httpapi", `import "os"`+"\n\n"+`var example = os.Getenv`), "internal/httpapi/example.go " + outside},
		{"another file of a reading package", example("internal/obs", `import "os"`+"\n\n"+`var example = os.Getenv("EXAMPLE_LIMIT")`), "internal/obs/example.go " + outside},
		{"loader called from a new file", example("cmd/brewmdmd", `import ("os"; "github.com/m7kni/brewmdm-control-plane/internal/config")`+"\n\n"+`func example() { _, _ = config.Load(os.LookupEnv) }`), "cmd/brewmdmd/example.go " + outside + ": internal/config.Load(os.LookupEnv)"},
		{"link to the runtime", example("internal/httpapi", "//go:linkname example syscall.runtime_envs\nfunc example() []string"), "uses go:linkname"},
		{"cgo", example("internal/httpapi", `import "C"`), "uses cgo"},
		{"process environment file", example("internal/httpapi", `const example = "/proc/self/environ"`), "names a process environment file"},
		{"import from tools", example("internal/httpapi", "import _ \"github.com/m7kni/brewmdm-control-plane/tools/adefixture\""), "internal/httpapi/example.go imports github.com/m7kni/brewmdm-control-plane/tools/adefixture, which the environment check does not scan"},
		{"import from a new root by a reading package", example("internal/config", "import _ `github.com/m7kni/brewmdm-control-plane/pkg/settings`"), "internal/config/example.go imports github.com/m7kni/brewmdm-control-plane/pkg/settings, which the environment check does not scan"},
		{"import of the module root", example("cmd/brewmdmd", "import _ \"github.com/m7kni/brewmdm-control-plane\""), "cmd/brewmdmd/example.go imports github.com/m7kni/brewmdm-control-plane, which the environment check does not scan"},
		{"key with another value under a build tag", map[string]string{
			"internal/config/example.go":     "package config\n\nfunc example(lookup LookupEnv) { _, _ = lookup(exampleKey) }\n",
			"internal/config/example_off.go": "//go:build !example\n\npackage config\n\nconst exampleKey = \"BREWMDM_HTTP_ADDR\"\n",
			"internal/config/example_on.go":  "//go:build example\n\npackage config\n\nconst exampleKey = \"variant_limit\"\n",
		}, "variant_limit is read by internal/config/example.go but has no classification"},
		{"key with another value per platform file", map[string]string{
			"internal/config/example.go":        "package config\n\nfunc example(lookup LookupEnv) { _, _ = lookup(exampleKey) }\n",
			"internal/config/example_darwin.go": "package config\n\nconst exampleKey = \"BREWMDM_HTTP_ADDR\"\n",
			"internal/config/example_linux.go":  "package config\n\nconst exampleKey = \"platform_limit\"\n",
		}, "internal/config/example_darwin.go and internal/config/example_linux.go both declare exampleKey in one build variant"},
		{"method declared per platform file", map[string]string{
			"internal/config/example.go":        "package config\n\ntype example struct{}\n",
			"internal/config/example_darwin.go": "package config\n\nfunc (example) key() string { return \"a\" }\n",
			"internal/config/example_linux.go":  "package config\n\nfunc (*example) key() string { return \"b\" }\n",
		}, "internal/config/example_darwin.go and internal/config/example_linux.go both declare example.key in one build variant"},
		{"second package in a reading directory", map[string]string{
			"internal/config/example.go": "//go:build ignore\n\npackage main\n",
		}, "internal/config/apple_business.go and internal/config/example.go mix packages config and main in one build variant"},
		{"exported key list", example("internal/config", "var ExampleKeys = []string{\"BREWMDM_HTTP_ADDR\"}\n\nfunc example(lookup LookupEnv) { for _, key := range ExampleKeys { _, _ = lookup(key) } }"), "ExampleKeys is exported, so another package can change it"},
		{"exported key variable", example("internal/config", "var ExampleKey = \"BREWMDM_HTTP_ADDR\"\n\nfunc example(lookup LookupEnv) { _, _ = lookup(ExampleKey) }"), "ExampleKey is exported, so another package can change it"},
		{"retired key's presence as a switch", loader(`if _, set := lookup("BREWMDM_QUOTA_CADENCE_SECONDS"); set { key = "on" }`), "BREWMDM_QUOTA_CADENCE_SECONDS is retired but is read by internal/config/config.go retiredKeysSet, internal/config/example.go example, want only internal/config/config.go retiredKeysSet"},
		{"ADE profile key's presence as a switch", within("internal/config/config.go", "_, adeSet := lookup(adeProfileKey)", "_, adeSet := lookup(adeProfileKey)\n\tif _, again := lookup(adeProfileKey); again { return nil, nil }"), "BREWMDM_MDM_ADE_PROFILE_UUID is retired but is read by internal/config/config.go loadMDMConfiguration, internal/config/config.go loadMDMConfiguration, want only internal/config/config.go loadMDMConfiguration"},
		{"retired key used", loader(`value, _ := lookup("BREWMDM_QUOTA_CADENCE_SECONDS"); key = value`), "BREWMDM_QUOTA_CADENCE_SECONDS is retired but internal/config/example.go uses its value"},
		{"ignored ADE profile key used", within("internal/config/config.go", "_, adeSet := lookup(adeProfileKey)", "ade, adeSet := lookup(adeProfileKey)"), "BREWMDM_MDM_ADE_PROFILE_UUID is retired but internal/config/config.go uses its value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reads, err := scanEnvironmentReads(tree(tc.changes))
			if err != nil {
				t.Fatal(err)
			}
			problems := environmentInputProblems(repo, environmentInventory, environmentClassKeys, environmentExceptionKeys, reads, nil)
			if !slices.ContainsFunc(problems, func(problem string) bool { return strings.Contains(problem, tc.want) }) {
				t.Fatalf("no problem contains %q; found:\n%s", tc.want, strings.Join(problems, "\n"))
			}
		})
	}
}
