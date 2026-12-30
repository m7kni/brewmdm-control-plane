package gaterecipe

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCIImagePublicationWaitsForCompilation(t *testing.T) {
	t.Parallel()
	var ci workflowFile
	readYAML(t, ".github/workflows/ci.yml", &ci)
	const workflow = "./.github/workflows/ci-image.yml"
	build, publish := ci.Jobs["container"], ci.Jobs["container-publish"]
	if needs, _ := build.Needs.([]any); !slices.Equal(needs, []any{"changes"}) ||
		build.Uses != workflow || len(build.Permissions) != 1 || build.Permissions["contents"] != "read" ||
		!strings.Contains(build.If, "github.event_name != 'push'") {
		t.Errorf("the unpublished build should start after path selection with a read-only token: %+v", build)
	}
	if needs, _ := publish.Needs.([]any); !slices.Equal(needs, []any{"changes", "go-build", "go-lint", "go-checks"}) ||
		publish.Uses != workflow || len(publish.Permissions) != 2 || publish.Permissions["packages"] != "write" ||
		publish.Permissions["contents"] != "read" || !strings.Contains(publish.If, "github.event_name == 'push' && github.ref == 'refs/heads/main'") ||
		strings.Contains(publish.If, "()") {
		t.Errorf("publication needs the main-push event and the successful Go build: %+v", publish)
	}
	step := ciStep(t, ".github/workflows/ci.yml", "go-build", "Build")
	if step.Run != "just build </dev/null" || step.If != "" {
		t.Errorf("the publishing dependency must compile every Go package: %+v", step)
	}
}

// Run the post-build publisher against two local commits, without a Git tag,
// Docker daemon or registry. Record the verification and the only allowed write.
func TestImageReleaseTag(t *testing.T) {
	t.Parallel()
	const workflow = ".github/workflows/ci-image.yml"
	step := ciStep(t, workflow, "image", "Tag the verified release index")
	if step.If != "${{ env.PUBLISH == 'true' }}" || step.Env["DIGEST"] != "${{ steps.rebuild.outputs.digest || steps.build.outputs.digest }}" {
		t.Fatal("release tagging must be publish-only and use the successful build digest")
	}
	const image = "registry.example.invalid/example/control-plane"
	const subject = "chore(main): release 1.2.3 (#42)"
	for _, tc := range []struct {
		name, version, title, registry string
		verify, push, fail             bool
	}{
		{"release", "1.2.3", subject, "missing", true, true, false},
		{"ordinary push", "1.2.2", "fix: ordinary change", "missing", false, false, false},
		{"subject alone", "1.2.2", subject, "missing", false, false, false},
		{"existing tag", "1.2.3", subject, "existing", true, false, true},
		{"lookup failed", "1.2.3", subject, "error", true, false, true},
		{"verification failed", "1.2.3", subject, "invalid", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFastFixture(t, nil, false)
			commit := func(version, title string) {
				f.put(t, ".release-please-manifest.json", fmt.Sprintf(`{".":%q}`, version))
				f.put(t, "CHANGELOG.md", "# Changelog\n\n## ["+version+"](https://example.invalid)\n")
				f.git(t, "add", ".release-please-manifest.json", "CHANGELOG.md")
				f.git(t, "commit", "--allow-empty", "-qm", title)
			}
			commit("1.2.2", "previous")
			commit(tc.version, tc.title)
			sha := prMergeGit(t, f, "rev-parse", "HEAD")
			for name, script := range map[string]string{
				"just": `echo "$*" >> calls
[ "$REGISTRY_STATE" != invalid ]`,
				"docker": `case "$*" in
  "buildx imagetools inspect --raw $IMAGE:v1.2.3")
    if [ -f pushed ]; then printf index; exit 0; fi
    case "$REGISTRY_STATE" in
      existing) printf different; exit 0 ;;
      error) echo denied >&2 ;;
      *) echo "ERROR: $IMAGE:v1.2.3: not found" >&2 ;;
    esac
    exit 1 ;;
  *) echo "$*" >> calls; touch pushed ;;
esac`,
			} {
				if err := os.WriteFile(filepath.Join(f.dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil { // #nosec G306 -- executable fixture in a private test directory.
					t.Fatal(err)
				}
			}
			f.put(t, "calls", "")
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "-c", step.Run) // #nosec G204 -- checked-in workflow with isolated fixtures.
			cmd.Dir = f.dir
			digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("index")))
			cmd.Env = []string{"PATH=" + f.dir + ":" + os.Getenv("PATH"), "IMAGE=" + image, "DIGEST=" + digest, "FULL_SHA=" + sha, "REGISTRY_STATE=" + tc.registry, "GITHUB_STEP_SUMMARY=" + filepath.Join(f.dir, "summary")}
			log, err := cmd.CombinedOutput()
			if (err != nil) != tc.fail || ctx.Err() != nil {
				t.Fatalf("release step: %v\n%s", err, log)
			}
			want := ""
			if tc.verify {
				want = "image-verify " + image + "@" + digest + " " + sha + "\n"
			}
			if tc.push {
				want += "buildx imagetools create --tag " + image + ":v1.2.3 " + image + "@" + digest + "\n"
			}
			if got, err := os.ReadFile(filepath.Join(f.dir, "calls")); err != nil || string(got) != want { // #nosec G304 -- private fixture.
				t.Fatalf("calls %q (%v), want %q", got, err, want)
			}
		})
	}
}

func TestImageMainPromotion(t *testing.T) {
	t.Parallel()
	const image = "registry.example.invalid/example/control-plane"
	sha := strings.Repeat("a", 40)
	digest := "sha256:" + strings.Repeat("b", 64)
	step := ciStep(t, ".github/workflows/ci-image.yml", "promote", "Promote the current tip to main")
	for _, tc := range []struct {
		name, tip, want string
		fail            bool
	}{
		{"current", sha, "buildx imagetools create --tag " + image + ":main " + image + "@" + digest + "\n", false},
		{"superseded", strings.Repeat("c", 40), "", false},
		{"unavailable", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, script := range map[string]string{
				"git": `[ "$1" = ls-remote ] && [ -n "$TIP" ] || exit 1
printf '%s\trefs/heads/main\n' "$TIP"`,
				"docker": `echo "$*" >> calls`,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil { // #nosec G306 -- executable fixture in a private test directory.
					t.Fatal(err)
				}
			}
			calls := filepath.Join(dir, "calls")
			if err := os.WriteFile(calls, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "-c", step.Run) // #nosec G204 -- checked-in workflow with isolated fixtures.
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "IMAGE=" + image, "DIGEST=" + digest, "GITHUB_SHA=" + sha, "TIP=" + tc.tip,
				"GITHUB_SERVER_URL=https://example.invalid", "GITHUB_REPOSITORY=example/control-plane"}
			if log, err := cmd.CombinedOutput(); (err != nil) != tc.fail || ctx.Err() != nil {
				t.Fatalf("promotion: %v\n%s", err, log)
			}
			if got, err := os.ReadFile(calls); err != nil || string(got) != tc.want { // #nosec G304 -- private fixture.
				t.Fatalf("calls %q (%v), want %q", got, err, tc.want)
			}
		})
	}
}

// Exercise the publisher's coordinate step and check the metadata it hands to
// Buildx, including on retry. The hosted OCI rehearsal covers the image itself.
func TestImagePublisherAttestationInputs(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	readYAML(t, ".github/workflows/ci-image.yml", &workflow)
	steps := make(map[string]workflowStep)
	for _, step := range workflow.Jobs["image"].Steps {
		steps[step.ID] = step
	}
	coords := steps["coords"].Run
	if coords == "" {
		t.Fatal("container job has no image coordinate step")
	}

	const provenance = "mode=min"
	const sbom = "generator=registry.example.invalid/scanner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	outputRef := regexp.MustCompile(`^\$\{\{\s*steps\.coords\.outputs\.([a-z_]+)\s*\}\}$`)
	for _, tc := range []struct {
		name, publish, ref, provenance, sbom string
	}{
		{"main", "true", "main", provenance, sbom},
		{"pull request", "false", "123/merge", "false", "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "outputs")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "-c", coords) // #nosec G204 -- checked-in workflow shell, synthetic inputs.
			cmd.Dir = dir
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"), "GITHUB_OUTPUT=" + output, "PUBLISH=" + tc.publish,
				"REGISTRY=registry.example.invalid", "REPOSITORY=example/control-plane", "REF_NAME=" + tc.ref,
				"FULL_SHA=" + strings.Repeat("a", 40), "IMAGE_PROVENANCE=" + provenance, "IMAGE_SBOM=" + sbom,
			}
			if log, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("compute image coordinates: %v\n%s", err, log)
			}
			raw, err := os.ReadFile(output) // #nosec G304 -- fixed file in t.TempDir.
			if err != nil {
				t.Fatal(err)
			}
			if tc.publish == "true" {
				const image = "registry.example.invalid/example/control-plane"
				if strings.Contains(string(raw), image+":main\n") || !strings.Contains(string(raw), image+":main-aaaaaaa\n") {
					t.Errorf("build must publish the commit tag without moving main: %s", raw)
				}
			}
			outputs := make(map[string]string)
			for _, line := range strings.Split(string(raw), "\n") {
				if key, value, ok := strings.Cut(line, "="); ok {
					outputs[key] = value
				}
			}
			for _, id := range []string{"build", "rebuild"} {
				for _, input := range []struct{ name, want string }{{"provenance", tc.provenance}, {"sbom", tc.sbom}} {
					got := fmt.Sprint(steps[id].With[input.name])
					if ref := outputRef.FindStringSubmatch(got); ref != nil {
						got = outputs[ref[1]]
					}
					if got != input.want {
						t.Errorf("%s: %s = %q, want %q", id, input.name, got, input.want)
					}
				}
			}
		})
	}
}
