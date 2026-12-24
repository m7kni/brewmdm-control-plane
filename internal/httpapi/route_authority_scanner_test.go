package httpapi

import (
	"testing"
	"testing/fstest"
)

func TestRouteScannerUnresolvedRouterPaths(t *testing.T) {
	t.Parallel()
	for _, registration := range []string{
		`path := "/planted"; r.Get(path, handler)`,
		`r.With(middleware).Method("GET", fmt.Sprintf("/%s", "planted"), handler)`,
		`r.Route(fmt.Sprintf("/%s", "planted"), func(child chi.Router) { child.Get("/leaf", handler) })`,
		`local := chi.NewRouter(); path := "/planted"; local.Get(path, handler)`,
	} {
		t.Run(registration, func(t *testing.T) {
			path := "internal/plant/routes.go"
			repo := fstest.MapFS{path: {Data: []byte("package plant\nimport chi \"github.com/go-chi/chi/v5\"\nfunc mount(r chi.Router) {" + registration + "}")}}
			_, unresolved := manifestRegistrations(t, repo, []string{path}, nil)
			if len(unresolved) == 0 {
				t.Fatal("unresolvable router path silently escaped the registration guard")
			}
		})
	}
}

func TestRouteScannerNonRouteServiceCalls(t *testing.T) {
	t.Parallel()
	path := "internal/plant/service.go"
	repo := fstest.MapFS{path: {Data: []byte(`package plant
func read(service Service, ctx Context, id string) { service.Get(ctx, id); service.Delete(ctx, id) }
`)}}
	registrations, unresolved := manifestRegistrations(t, repo, []string{path}, nil)
	if len(registrations) != 0 || len(unresolved) != 0 {
		t.Fatalf("service calls are not routes: %+v %v", registrations, unresolved)
	}
}
