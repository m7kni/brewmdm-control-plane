package fleetconfig

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type emptyGitLayers struct{ commit string }

func (g emptyGitLayers) RoundTrip(r *http.Request) (*http.Response, error) {
	body := "[]"
	if strings.Contains(r.URL.Path, "/commits/") {
		body = g.commit
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

// A held table lock keeps one query waiting. Each read must end that query at
// its own limit, long before the caller's request ends. The test changes the
// package's limit, so it must not run in parallel.
func TestFleetReadsEndASlowQueryAtTheirLimit(t *testing.T) {
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	service, err := NewService(h.ApplicationPool(), Limits{MaximumTargets: 100})
	if err != nil {
		t.Fatal(err)
	}
	export := ExportRequest{SourceRevision: strings.Repeat("a", 40), Scope: Scope{Mode: "complete"}}
	exported, err := service.Export(t.Context(), export)
	if err != nil {
		t.Fatal(err)
	}
	transport := emptyGitLayers{commit: export.SourceRevision}
	git := GitSource{Repository: "example/config", Ref: "main", Environment: "prod"}
	group, err := readGitFile([]byte(`[{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"a","desiredState":"absent"}]`), "base/groups.json", gitDynamicGroup, service.limits)
	if err != nil {
		t.Fatal(err)
	}
	reads := map[string]func(context.Context) error{
		"export": func(ctx context.Context) error { _, err := service.Export(ctx, export); return err },
		"plan": func(ctx context.Context) error {
			_, err := service.Plan(ctx, PlanRequest{Root: exported.Root, Files: exported.Files})
			return err
		},
		"Git comparison": func(ctx context.Context) error { _, err := service.CompareGit(ctx, nil, git, transport); return err },
		"portable Git comparison": func(ctx context.Context) error {
			_, err := service.comparePortableLayers(ctx, nil, git, export.SourceRevision, map[string]gitLayer{"preprod": {}, "prod": group})
			return err
		},
		"Git plan": func(ctx context.Context) error {
			_, err := service.planConnection(ctx, nil, runtimesettings.GitConnection{Repository: git.Repository, Ref: git.Ref, Environment: git.Environment}, transport, nil)
			return err
		},
	}
	for name, read := range reads {
		if err := read(t.Context()); err != nil {
			t.Fatalf("%s without a lock: %v", name, err)
		}
	}

	lock, err := h.AdminPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.Background()) }()
	if _, err = lock.Exec(t.Context(), `LOCK TABLE device_groups IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	limit := fleetBounds.DomainReadTimeoutSeconds
	fleetBounds.DomainReadTimeoutSeconds = 1
	defer func() { fleetBounds.DomainReadTimeoutSeconds = limit }()
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			request, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			start := time.Now()
			err := read(request)
			if request.Err() != nil {
				t.Fatalf("a query ran for %s, until the request ended, past the read limit of 1s", time.Since(start).Round(time.Second))
			}
			requireCode(t, err, "unavailable")
		})
	}
}
