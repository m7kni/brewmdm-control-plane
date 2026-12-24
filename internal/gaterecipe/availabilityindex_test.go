package gaterecipe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The publisher holds a write token, so it takes exactly the two registry files, whole, and a list
// that lost packages does not replace a good one.
func TestAvailabilityPublisherTakesOnlyAWholeRegistry(t *testing.T) {
	t.Parallel()
	shipped, err := os.ReadFile(filepath.Join(repoRoot, "internal/availabilityindex/embedded/registry.v1"))
	if err != nil {
		t.Fatal(err)
	}
	directory := func(payload []byte) string {
		t.Helper()
		dir, digest := t.TempDir(), sha256.Sum256(payload)
		for name, contents := range map[string][]byte{"registry.v1": payload, "registry.v1.sha256": []byte(hex.EncodeToString(digest[:]) + "\n")} {
			if err := os.WriteFile(filepath.Join(dir, name), contents, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	publish := func(dir string) (string, error) {
		command := exec.CommandContext(t.Context(), "python3", "-B", "tools/availabilityfeeds/publish.py", "--dry-run",
			"--repository", "owner/name", "--base", "abc", "--base-branch", "main", "--directory", dir) // #nosec G204 -- fixed script.
		command.Dir = repoRoot
		output, err := command.CombinedOutput()
		return string(output), err
	}

	lines := strings.SplitAfter(strings.TrimSuffix(string(shipped), "\n"), "\n")
	output, err := publish(directory([]byte(strings.Join(lines[:len(lines)-1], "") + "formula\tzzz-new\tf\tf\t0\n")))
	if err != nil {
		t.Fatalf("publish refused a refreshed list: %v\n%s", err, output)
	}
	var change struct {
		Pull  struct{ Title, Head, Base, Body string }
		Paths []string
	}
	if err := json.Unmarshal([]byte(output), &change); err != nil {
		t.Fatal(err)
	}
	if strings.Join(change.Paths, " ") != "internal/availabilityindex/embedded/registry.v1 internal/availabilityindex/embedded/registry.v1.sha256" || change.Pull.Base != "main" {
		t.Errorf("change = %+v", change)
	}
	// The pull request check reads the task line.
	if !strings.HasPrefix(change.Pull.Body, "Task: none, ") || !strings.Contains(change.Pull.Body, " 1 added, 1 removed, 0 with a different answer") {
		t.Errorf("body = %s", change.Pull.Body)
	}

	extra := directory(shipped)
	if err := os.WriteFile(filepath.Join(extra, "justfile"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	altered := directory(shipped)
	if err := os.WriteFile(filepath.Join(altered, "registry.v1"), append([]byte{}, shipped[:len(shipped)-1]...), 0o600); err != nil { // #nosec G703 -- a fixed name in a test directory.
		t.Fatal(err)
	}
	linked := directory(shipped)
	if err := os.Remove(filepath.Join(linked, "registry.v1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(altered, "registry.v1"), filepath.Join(linked, "registry.v1")); err != nil {
		t.Fatal(err)
	}
	for dir, refusal := range map[string]string{
		extra: "got: justfile", altered: "does not match its digest", linked: "not a plain file",
		directory([]byte(strings.Join(lines[:len(lines)/2], ""))): "the new list has",
	} {
		if output, err := publish(dir); err == nil || !strings.Contains(output, refusal) {
			t.Errorf("publish = %v, want a refusal with %q:\n%s", err, refusal, output)
		}
	}
}

// The publisher starts its branch at the commit the list was built from, commits the two files and
// opens one pull request. While that one is open it writes nothing.
func TestAvailabilityPublisherOpensOnePullRequest(t *testing.T) {
	t.Parallel()
	const branch = "/repos/owner/name/git/refs/heads/availability-index/refresh"
	for _, test := range []struct {
		name, open string
		branch     int
		want       []string
	}{
		{"first refresh", `[]`, http.StatusUnprocessableEntity, []string{"GET /repos/owner/name/pulls", "PATCH " + branch, "POST /repos/owner/name/git/refs", "POST /graphql", "POST /repos/owner/name/pulls"}},
		{"a branch left by an earlier refresh", `[]`, http.StatusOK, []string{"GET /repos/owner/name/pulls", "PATCH " + branch, "POST /graphql", "POST /repos/owner/name/pulls"}},
		{"the last refresh is still open", `[{"html_url":"https://example.invalid/1"}]`, http.StatusOK, []string{"GET /repos/owner/name/pulls"}},
		{"no right to write", `[]`, http.StatusForbidden, []string{"GET /repos/owner/name/pulls", "PATCH " + branch}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var mu sync.Mutex
			var calls []string
			var commit string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, r.Method+" "+r.URL.Path)
				switch {
				case r.Header.Get("Authorization") != "Bearer test-token":
					w.WriteHeader(http.StatusUnauthorized)
				case r.Method == http.MethodGet:
					if r.URL.Query().Get("head") != "owner:availability-index/refresh" || r.URL.Query().Get("state") != "open" {
						w.WriteHeader(http.StatusBadRequest)
					}
					_, _ = io.WriteString(w, test.open)
				case r.Method == http.MethodPatch:
					w.WriteHeader(test.branch)
					_, _ = io.WriteString(w, `{}`)
				case r.URL.Path == "/graphql":
					commit = string(body)
					_, _ = io.WriteString(w, `{"data":{"createCommitOnBranch":{"commit":{"oid":"def"}}}}`)
				default:
					_, _ = io.WriteString(w, `{"html_url":"https://example.invalid/2"}`)
				}
			}))
			t.Cleanup(server.Close)
			dir := t.TempDir()
			for _, name := range []string{"registry.v1", "registry.v1.sha256"} {
				contents, err := os.ReadFile(filepath.Join(repoRoot, "internal/availabilityindex/embedded", name)) // #nosec G304 -- fixed names.
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name), contents, 0o600); err != nil { // #nosec G703 -- a fixed name in a test directory.
					t.Fatal(err)
				}
			}
			command := exec.CommandContext(t.Context(), "python3", "-B", "tools/availabilityfeeds/publish.py",
				"--repository", "owner/name", "--base", "abc", "--base-branch", "main", "--directory", dir) // #nosec G204 -- fixed script.
			command.Dir = repoRoot
			command.Env = append(os.Environ(), "GITHUB_API_URL="+server.URL, "GITHUB_TOKEN=test-token")
			output, err := command.CombinedOutput()
			if (err != nil) != (test.branch == http.StatusForbidden) {
				t.Fatalf("publish = %v\n%s", err, output)
			}
			mu.Lock()
			defer mu.Unlock()
			if strings.Join(calls, "\n") != strings.Join(test.want, "\n") {
				t.Fatalf("calls = %q, want %q", calls, test.want)
			}
			if commit != "" && !strings.Contains(commit, `"expectedHeadOid": "abc"`) {
				t.Errorf("the commit does not name the commit it follows")
			}
		})
	}
}

// The job that downloads and builds holds no token that can write.
func TestAvailabilityWorkflowKeepsTheTokenFromTheBuild(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	text := readYAML(t, ".github/workflows/availability-index.yml", &workflow)
	generate, publish, found := strings.Cut(string(text), "\n  publish:\n")
	if !found {
		t.Fatal("availability-index.yml has no publish job")
	}
	for _, refused := range []string{"id-token", "broker-token", ": write", "secrets."} {
		if strings.Contains(generate, refused) {
			t.Errorf("the building job holds %q", refused)
		}
	}
	for _, refused := range []string{"just ", "go run", "setup-go"} {
		if strings.Contains(publish, refused) {
			t.Errorf("the publishing job builds: %q", refused)
		}
	}
}

func TestAvailabilityRefreshPrecedesPublishedImage(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	readYAML(t, ".github/workflows/ci-image.yml", &workflow)
	refresh, builds := 0, 0
	for _, step := range workflow.Jobs["image"].Steps {
		if strings.Contains(step.Run, "just availability-index-refresh release") {
			refresh++
			if !strings.Contains(step.If, "env.PUBLISH == 'true'") {
				t.Error("offline and pull request builds must use the committed list")
			}
		}
		if strings.HasPrefix(step.Uses, "docker/build-push-action@") {
			builds++
			if refresh != 1 || step.With["context"] != "." {
				t.Errorf("%s must build the refreshed working tree", step.ID)
			}
		}
	}
	if builds == 0 || refresh != 1 {
		t.Errorf("got %d refreshes for %d image builds, want one refresh before publication", refresh, builds)
	}
}

func TestAvailabilityToolsBuildWithoutModuleDownloads(t *testing.T) {
	t.Parallel()
	cmd := exec.CommandContext(t.Context(), "go", "list", "-deps", "./tools/availabilityfeeds", "./tools/availabilityindexgen")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOPROXY=off", "GOWORK=off", "GOMODCACHE="+t.TempDir())
	if _, err := cmd.Output(); err != nil {
		t.Fatalf("availability builds should need only the Go standard library: %v", err)
	}
}
