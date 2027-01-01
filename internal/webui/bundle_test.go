package webui

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

const goodIndex = `<!doctype html><html><head><script type="module" crossorigin src="/assets/index-a.js"></script><link rel="stylesheet" crossorigin href="/assets/index-a.css"></head><body><div id="root"></div></body></html>`

func file(body string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(body)} }

func TestHandlerRefusesAMissingBundle(t *testing.T) {
	t.Parallel()
	if _, err := handlerFor(fstest.MapFS{}, config.Faro{}); !errors.Is(err, ErrConsoleBundleMissing) {
		t.Fatalf("handlerFor(empty) error = %v, want ErrConsoleBundleMissing", err)
	}
}

func TestHandlerRefusesABrokenBundle(t *testing.T) {
	t.Parallel()
	for name, bundle := range map[string]fstest.MapFS{
		"no entry script": {"index.html": file(`<!doctype html><div id="root"></div>`)},
		"external entry":  {"index.html": file(`<script type="module" src="https://example.test/a.js"></script>`)},
		"missing entry":   {"index.html": file(goodIndex), "assets/index-a.css": file("a{}")},
		"missing style":   {"index.html": file(goodIndex), "assets/index-a.js": file("1")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := handlerFor(bundle, config.Faro{}); err == nil {
				t.Fatal("handlerFor accepted a broken bundle")
			}
		})
	}
}

func TestHandlerServesACompleteBundle(t *testing.T) {
	t.Parallel()
	handler, err := handlerFor(fstest.MapFS{
		"index.html": file(goodIndex), "assets/index-a.js": file("1"), "assets/index-a.css": file("a{}"),
	}, config.Faro{})
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `<div id="root">`) {
		t.Fatalf("GET / = %d %q", recorder.Code, recorder.Body.String())
	}
}

var (
	tagAssignment = regexp.MustCompile(`[\s;]tags=("[^"]*"|[^\s;]+)`)
	serverBuild   = regexp.MustCompile(`go build ([^&;]*)-o /out/brewmdmd \./cmd/brewmdmd\s`)
)

// serverBuildKeepsTheBundle reports why the image's server build could compile
// without the console_bundle tag: the one step that builds it starts from the
// default tag list, every later assignment only appends to that list, and the
// build uses the list.
func serverBuildKeepsTheBundle(dockerfile string) error {
	var steps []string
	for _, step := range strings.Split(strings.ReplaceAll(dockerfile, "\\\n", " "), "\n") {
		if serverBuild.MatchString(step + " ") {
			steps = append(steps, step)
		}
	}
	if len(steps) != 1 {
		return fmt.Errorf("%d Dockerfile steps build brewmdmd, want 1", len(steps))
	}
	step := steps[0] + " "
	build := serverBuild.FindStringSubmatchIndex(step)
	flags := step[build[2]:build[3]]
	if !strings.HasPrefix(flags, `-tags="${tags}" `) || strings.Count(flags, "-tags") != 1 {
		return fmt.Errorf("the brewmdmd build does not use the tag list: go build %s", flags)
	}
	assignments := tagAssignment.FindAllStringSubmatch(step[:build[0]], -1)
	if len(assignments) == 0 || assignments[0][1] != "http2legacy,console_bundle" {
		return fmt.Errorf("the brewmdmd build tags start as %v, want http2legacy,console_bundle", assignments)
	}
	for _, assignment := range assignments[1:] {
		if !strings.HasPrefix(assignment[1], `"${tags},`) {
			return fmt.Errorf("the brewmdmd build replaces its tag list with %s", assignment[1])
		}
	}
	return nil
}

// The server is the only binary that embeds the console, so its image build must require it.
func TestReleaseImageBuildsTheServerWithTheBundle(t *testing.T) {
	t.Parallel()
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	text := string(dockerfile)
	if err := serverBuildKeepsTheBundle(text); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"default without the tag":   {"tags=http2legacy,console_bundle &&", "tags=http2legacy &&"},
		"tag list replaced":         {`tags="${tags},labcapture"`, "tags=labcapture"},
		"tag list replaced, quoted": {`tags="${tags},labcapture"`, `tags="http2legacy,labcapture"`},
		"build ignores the list":    {`go build -tags="${tags}" -trimpath`, "go build -tags=http2legacy -trimpath"},
		"build overrides the list":  {`go build -tags="${tags}" -trimpath`, `go build -tags="${tags}" -tags=http2legacy -trimpath`},
		"build without tags":        {`go build -tags="${tags}" -trimpath`, "go build -trimpath"},
	} {
		mutated := strings.Replace(text, change[0], change[1], 1)
		if mutated == text {
			t.Errorf("%s: the Dockerfile no longer contains %q", name, change[0])
		} else if serverBuildKeepsTheBundle(mutated) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if !strings.Contains(text, "COPY --from=web-build /src/internal/webui/dist ./internal/webui/dist") {
		t.Fatal("Dockerfile does not copy the built console into the Go build")
	}
}

func TestWebImageFrozenInstallSeesWorkspacePolicy(t *testing.T) {
	t.Parallel()
	const (
		workspace = "/src/web"
		policy    = "web/pnpm-workspace.yaml"
	)
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	frozenInstall := regexp.MustCompile(`\bpnpm\s+install\s+--frozen-lockfile\b`)
	var webStage, policyCopied bool
	var workdir string
	for _, step := range strings.Split(strings.ReplaceAll(string(dockerfile), "\\\n", " "), "\n") {
		fields := strings.Fields(step)
		if len(fields) < 2 {
			continue
		}
		if strings.EqualFold(fields[0], "FROM") {
			webStage = len(fields) >= 4 && strings.EqualFold(fields[len(fields)-2], "AS") && fields[len(fields)-1] == "web-build"
			workdir, policyCopied = "", false
			continue
		}
		if !webStage {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "WORKDIR":
			workdir = fields[1]
		case "COPY":
			dest := fields[len(fields)-1]
			if (dest == workspace+"/" || (dest == "./" && workdir == workspace)) &&
				!slices.ContainsFunc(fields[1:], func(field string) bool { return strings.HasPrefix(field, "--from=") }) &&
				slices.Contains(fields[1:len(fields)-1], policy) {
				policyCopied = true
			}
		case "RUN":
			if frozenInstall.MatchString(step) {
				if workdir != workspace || !policyCopied {
					t.Fatalf("web-build must copy %s into %s before pnpm install --frozen-lockfile", policy, workspace)
				}
				return
			}
		}
	}
	t.Fatal("Dockerfile web-build has no frozen pnpm install")
}
