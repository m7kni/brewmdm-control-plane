package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/token"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
)

// TestRegisteredOpenAPIContract compares the public document with the handlers
// actually mounted by NewRouter. The exception file contains omissions only:
// neither a new omission nor an exception that has gone stale is allowed.
func TestRegisteredOpenAPIContract(t *testing.T) {
	seen := map[string]bool{}
	sources := newContractSources(t)
	missing := map[string]map[string]bool{}
	admission := contractFacts{}
	sources.inspectContractHandler(t, serveAgentOperation, admission)
	limited := httptest.NewRecorder()
	writeAgentAdmissionFailure(limited, &apitoken.RateLimitedError{RetryAfter: 3})
	if limited.Code != http.StatusTooManyRequests || limited.Header().Get("Retry-After") != "3" {
		t.Fatal("unexpected credential rate refusal")
	}
	// The serving composition wins. Also check registrations unique to
	// the legacy composition, which does not mount the same session routes.
	for _, config := range []RouterConfig{oidcOnlyManifestConfig(t), fullManifestRouterConfig(t)} {
		router := composeFullManifestRouter(t, config)
		doc := fetchOpenAPIDocument(t, router)
		checked := map[string]bool{}
		err := chi.Walk(router.(chi.Routes), func(method, path string, h http.Handler, _ ...func(http.Handler) http.Handler) error {
			path = strings.ReplaceAll(path, "/*/", "/")
			key := method + " " + path
			if seen[key] {
				return nil
			}
			seen[key] = true
			item := apiReferenceMap(apiReferenceMap(doc["paths"])[path])
			op := apiReferenceMap(item[strings.ToLower(method)])
			if op == nil {
				if strings.HasPrefix(path, "/api/v1/") {
					t.Errorf("operator route must be published: %s", key)
				}
				missing[key] = map[string]bool{"operation": true}
				return nil
			}
			facts := contractFacts{}
			_, _, agent, err := agentAdmission(routeAuthorityManifest[key], h)
			if err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
			if agent {
				maps.Copy(facts, admission)
				// Even a route with its own 429 (for example a busy import)
				// must describe the refusal sent before its handler runs.
				r := apiReferenceMap(apiReferenceMap(op["responses"])["429"])
				schema := apiReferenceMap(apiReferenceMap(r["content"])["application/json"])["schema"]
				if schema != nil {
					encoded, err := json.Marshal(schema)
					if err != nil {
						return err
					}
					if !checked[string(encoded)] {
						if err := validateLayerResponse(t, doc, path, strings.ToLower(method), "429", limited.Body.Bytes()); err != nil {
							t.Errorf("%s 429 schema rejects the credential refusal: %v", key, err)
						}
						checked[string(encoded)] = true
					}
				}
			}
			switch leaf := h.(type) {
			case readScopedOperation:
				sources.inspectContractHandler(t, leaf.scoped, facts)
				h = leaf.handler
			case agentOperation:
				h = leaf.handler
			case grantedAgentOperation:
				h = leaf.handler
			case fleetConfigReadOperation:
				h = leaf.HandlerFunc
			}
			sources.inspectContractHandler(t, h, facts)
			if gaps := facts.contractGaps(doc, item, op, path); len(gaps) > 0 {
				missing[key] = gaps
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		// A published 405 stub (usually HEAD) has no registered handler,
		// but a generator still needs every argument in its path template.
		for path, raw := range apiReferenceMap(doc["paths"]) {
			item := apiReferenceMap(raw)
			for method, value := range item {
				op := apiReferenceMap(value)
				key := strings.ToUpper(method) + " " + path
				if seen[key] || op["responses"] == nil {
					continue
				}
				if gaps := (contractFacts{}).contractGaps(doc, item, op, path); len(gaps) > 0 {
					missing[key] = gaps
				}
			}
		}
	}
	t.Logf("checked %d registered operations", len(seen))
	compareContractExceptions(t, missing)
}

// A negative control for each kind of omission. Use a real handler and
// remove just the declarations, leaving the handler and its helpers intact.
func TestOpenAPIContractDetectsMissingFacts(t *testing.T) {
	facts := contractFacts{}
	newContractSources(t).inspectContractHandler(t, deviceGroupRoutes{}.revise, facts)
	op := map[string]any{"responses": map[string]any{"200": map[string]any{"description": "OK"}}}
	gaps := facts.contractGaps(nil, nil, op, "/groups/{groupId}")
	for _, want := range []string{"path:groupId", "header:Idempotency-Key", "status:400", "body:200"} {
		if !gaps[want] {
			t.Errorf("did not flag %s in %v", want, gaps)
		}
	}
}

type contractFacts map[string]bool

var contractSlot = regexp.MustCompile(`\{([^}:]+)(:[^}]*)?\}`)

func (facts contractFacts) contractGaps(doc, item, op map[string]any, path string) map[string]bool {
	for _, slot := range contractSlot.FindAllStringSubmatch(path, -1) {
		facts["path:"+slot[1]] = true
	}
	for _, container := range []map[string]any{item, op} {
		params, _ := container["parameters"].([]any)
		for _, raw := range params {
			p := apiReferenceResolve(doc, apiReferenceMap(raw))
			if len(apiReferenceResolve(doc, apiReferenceMap(p["schema"]))) == 0 {
				continue
			}
			name, _ := p["name"].(string)
			if p["in"] == "path" && p["required"] == true {
				delete(facts, "path:"+name)
			}
			browser := name == "Sec-Fetch-Mode" || name == "Sec-Fetch-Site" || name == "Origin" || name == "X-CSRF-Token"
			if p["in"] == "header" && (p["required"] == true || (browser && p["x-required-with-browser-session"] == true)) {
				delete(facts, "header:"+http.CanonicalHeaderKey(name))
			}
		}
	}
	gaps := map[string]bool{}
	for fact := range facts {
		kind, name, _ := strings.Cut(fact, ":")
		switch kind {
		case "path", "header":
			gaps[fact] = true
		default:
			response := apiReferenceResolve(doc, apiReferenceMap(apiReferenceMap(op["responses"])[name]))
			if len(response) == 0 {
				gaps["status:"+name] = true
				continue
			}
			if kind == "retry" {
				header := apiReferenceResolve(doc, apiReferenceMap(apiReferenceMap(response["headers"])["Retry-After"]))
				if apiReferenceResolve(doc, apiReferenceMap(header["schema"]))["type"] != "integer" {
					gaps[fact] = true
				}
			}
			if kind == "body" {
				content := apiReferenceMap(response["content"])
				if len(content) == 0 {
					gaps[fact] = true
				}
				for _, media := range content {
					if len(apiReferenceResolve(doc, apiReferenceMap(apiReferenceMap(media)["schema"]))) == 0 {
						gaps[fact] = true
					}
				}
			}
		}
	}
	return gaps
}

func compareContractExceptions(t *testing.T, missing map[string]map[string]bool) {
	t.Helper()
	raw, err := os.ReadFile("testdata/openapi-exceptions.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			t.Fatalf("invalid exception: %s", line)
		}
		key := fields[0] + " " + fields[1]
		for _, group := range fields[2:] {
			kind, values, ok := strings.Cut(group, ":")
			for _, value := range strings.Split(values, ",") {
				fact := group
				if ok {
					fact = kind + ":" + value
				}
				if !missing[key][fact] {
					t.Errorf("remove stale OpenAPI exception %s %s", key, fact)
				}
				delete(missing[key], fact)
			}
		}
	}
	for _, key := range manifestSortedKeys(missing) {
		if gaps := missing[key]; len(gaps) > 0 {
			t.Errorf("OpenAPI missing %s %s", key, strings.Join(manifestSortedKeys(gaps), " "))
		}
	}
}

// Bound method pointers point to compiler-generated wrappers. Index methods
// by receiver and closures by source position, so identical method names and
// two closures in the same registration function stay distinct.
type contractSource struct {
	body               *ast.BlockStmt
	receiver, variable string
}
type contractSources struct {
	fields   map[string]string
	packages map[string]map[string]contractSource
	statuses map[string]string
}

func newContractSources(t *testing.T) contractSources {
	s := contractSources{fields: map[string]string{}, packages: map[string]map[string]contractSource{}, statuses: map[string]string{}}
	_, file := manifestParse(t, os.DirFS(build.Default.GOROOT), "src/net/http/status.go")
	for spec := range ast.Preorder(file) {
		if v, ok := spec.(*ast.ValueSpec); ok && len(v.Values) == 1 {
			if lit, ok := v.Values[0].(*ast.BasicLit); ok {
				s.statuses[v.Names[0].Name] = lit.Value
			}
		}
	}
	if s.statuses["StatusOK"] != "200" {
		t.Fatal("cannot read HTTP status constants")
	}
	return s
}

func (s contractSources) indexContractSources(t *testing.T, dir string) map[string]contractSource {
	if pkg := s.packages[dir]; pkg != nil {
		return pkg
	}
	repo := os.DirFS("../..")
	paths, err := fs.Glob(repo, dir+"/*.go")
	if err != nil {
		t.Fatal(err)
	}
	pkg := map[string]contractSource{}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		fset, file := manifestParse(t, repo, path)
		for _, decl := range file.Decls {
			if group, ok := decl.(*ast.GenDecl); ok && group.Tok == token.TYPE {
				for _, spec := range group.Specs {
					def := spec.(*ast.TypeSpec)
					if st, ok := def.Type.(*ast.StructType); ok {
						for _, field := range st.Fields.List {
							if typ, ok := field.Type.(*ast.Ident); ok {
								for _, id := range field.Names {
									s.fields[dir+"."+def.Name.Name+"."+id.Name] = typ.Name + "."
								}
							}
						}
					}
				}
			}
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			src := contractSource{body: fn.Body}
			if fn.Recv != nil {
				r := fn.Recv.List[0]
				typ := r.Type
				if ptr, ok := typ.(*ast.StarExpr); ok {
					typ = ptr.X
				}
				id, ok := typ.(*ast.Ident)
				if !ok {
					continue
				}
				src.receiver = id.Name + "."
				if len(r.Names) > 0 {
					src.variable = r.Names[0].Name
				}
			}
			pkg[src.receiver+fn.Name.Name] = src
			for n := range ast.Preorder(fn.Body) {
				if lit, ok := n.(*ast.FuncLit); ok {
					closure := src
					closure.body = lit.Body
					pkg[fmt.Sprintf("%s:%d", filepath.Base(path), fset.Position(lit.Pos()).Line)] = closure
				}
			}
		}
	}
	s.packages[dir] = pkg
	return pkg
}

// Follow calls to package helpers, methods of this receiver, and the
// receiver's local delegates (notably the shared browser request checks).
// A shared error mapper can cover several branches. Its possible responses
// are a conservative union, not a claim that every input reaches every arm.
func (s contractSources) inspectContractHandler(t *testing.T, handler any, facts contractFacts) {
	v := reflect.ValueOf(handler)
	if v.Kind() != reflect.Func || v.IsNil() {
		t.Fatalf("unrecognised registered handler %T", handler)
	}
	pc := v.Pointer()
	fn := runtime.FuncForPC(pc)
	dir, name, _ := strings.Cut(strings.TrimPrefix(fn.Name(), manifestModulePath+"/"), ".")
	name = strings.NewReplacer("(*", "", ")", "", "-fm", "").Replace(name)
	pkg := s.indexContractSources(t, dir)
	if _, ok := pkg[name]; !ok {
		path, line := fn.FileLine(pc)
		name = fmt.Sprintf("%s:%d", filepath.Base(path), line)
		if _, ok := pkg[name]; !ok {
			t.Fatalf("no source for handler %s (%s)", fn.Name(), name)
		}
	}
	seen := map[string]bool{}
	var visit func(string)
	visit = func(key string) {
		src, ok := pkg[key]
		if !ok || seen[key] {
			return
		}
		seen[key] = true
		recordRequiredHeaders(src.body, facts)
		writesBody := false
		for n := range ast.Preorder(src.body) {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && sel.Sel.Name == "Write" && (id.Name == "w" || id.Name == "writer") {
						writesBody = true
					}
					if enc, ok := sel.X.(*ast.CallExpr); ok && sel.Sel.Name == "Encode" && len(enc.Args) == 1 {
						if id, ok := enc.Args[0].(*ast.Ident); ok && (id.Name == "w" || id.Name == "writer") {
							writesBody = true
						}
					}
				}
			}
		}
		for n := range ast.Preorder(src.body) {
			switch node := n.(type) {
			case *ast.CallExpr:
				var callee string
				switch f := node.Fun.(type) {
				case *ast.Ident:
					callee = f.Name
					visit(callee)
				case *ast.SelectorExpr:
					callee = f.Sel.Name
					if id, ok := f.X.(*ast.Ident); ok && id.Name == src.variable {
						visit(src.receiver + callee)
					}
					if field, ok := f.X.(*ast.SelectorExpr); ok {
						if id, ok := field.X.(*ast.Ident); ok && id.Name == src.variable {
							if typ := s.fields[dir+"."+src.receiver+field.Sel.Name]; typ != "" {
								visit(typ + callee)
							}
						}
					}
				}
				if callee == "WriteHeader" && writesBody {
					callee = "writeBody"
				}
				s.recordContractCall(facts, callee, node.Args)
			case *ast.ReturnStmt:
				if strings.HasSuffix(key, "Status") {
					s.recordContractCall(facts, "writeStatus", node.Results)
				}
			case *ast.CompositeLit:
				if id, ok := node.Type.(*ast.Ident); ok && id.Name == "FailureSet" {
					// Use the server's actual mapping from failure phases to status codes.
					for _, elem := range node.Elts {
						if kv, ok := elem.(*ast.KeyValueExpr); ok {
							var set FailureSet
							field := reflect.ValueOf(&set).Elem().FieldByName(kv.Key.(*ast.Ident).Name)
							if field.IsValid() && field.Kind() == reflect.Interface {
								field.Set(reflect.ValueOf(errors.New("refusal")))
								facts["body:"+strconv.Itoa(ResolveFailure(set).Status)] = true
							}
						}
					}
				}
			}
		}
	}
	visit(name)
}

func (s contractSources) recordContractCall(facts contractFacts, callee string, args []ast.Expr) {
	switch callee {
	case "NotFound":
		facts["body:404"] = true
	case "Set":
		if len(args) == 2 {
			if lit, ok := args[0].(*ast.BasicLit); ok && lit.Value == `"Retry-After"` {
				facts["retry:429"] = true
			}
		}
		return
	case "exactSingletonHeader", "exactNonEmptyVisibleHeader", "exactSingletonHeaderValue", "ownerTransportHeader", "reportTransportHeader", "exactReportHeader":
		if len(args) > 1 {
			if arg, ok := args[1].(*ast.BasicLit); ok {
				name, _ := strconv.Unquote(arg.Value)
				facts.requireContractHeader(name)
			}
		}
		return
	}
	for _, arg := range args {
		var status string
		switch x := arg.(type) {
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && id.Name == "http" {
				status = s.statuses[x.Sel.Name]
			}
		case *ast.BasicLit:
			if x.Kind == token.INT && (strings.HasPrefix(callee, "write") || callee == "WriteHeader" || callee == "Error") {
				status = x.Value
			}
		}
		if len(status) != 3 || status < "200" || status > "599" {
			continue
		}
		kind := "body:"
		if callee == "WriteHeader" || status == "204" || status[0] == '3' {
			kind = "status:"
		}
		facts[kind+status] = true
	}
}

func (facts contractFacts) requireContractHeader(name string) {
	switch name {
	case "", "Accept", "Authorization", "Content-Type": // OpenAPI describes these with content and security.
	default:
		facts["header:"+http.CanonicalHeaderKey(name)] = true
	}
}

// Look for an empty value or a missing singleton, including a local that
// holds Header.Get or Header.Values. Merely reading a header, or refusing
// a request that supplies it, does not make it mandatory.
func recordRequiredHeaders(body *ast.BlockStmt, facts contractFacts) {
	locals := map[string]string{}
	header := func(expr ast.Expr) string {
		if id, ok := expr.(*ast.Ident); ok {
			return locals[id.Name]
		}
		call, ok := expr.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return ""
		}
		method, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (method.Sel.Name != "Get" && method.Sel.Name != "Values") {
			return ""
		}
		field, ok := method.X.(*ast.SelectorExpr)
		lit, isLit := call.Args[0].(*ast.BasicLit)
		if !ok || field.Sel.Name != "Header" || !isLit {
			return ""
		}
		name, _ := strconv.Unquote(lit.Value)
		return name
	}
	for n := range ast.Preorder(body) {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) == 1 && len(x.Rhs) == 1 {
				if id, ok := x.Lhs[0].(*ast.Ident); ok {
					locals[id.Name] = header(x.Rhs[0])
				}
			}
		case *ast.BinaryExpr:
			val, ok := x.Y.(*ast.BasicLit)
			if !ok {
				continue
			}
			if x.Op == token.EQL && val.Value == `""` {
				facts.requireContractHeader(header(x.X))
			}
			if x.Op == token.NEQ && val.Value == "1" {
				if call, ok := x.X.(*ast.CallExpr); ok && len(call.Args) == 1 {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "len" {
						facts.requireContractHeader(header(call.Args[0]))
					}
				}
			}
		}
	}
}
