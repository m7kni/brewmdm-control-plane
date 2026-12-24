package baseline

import (
	"os/exec"
	"strings"
	"testing"
)

// lockAppendOnly reports why current is not base with zero or more lines
// appended: an edited, removed or reordered published line breaks it.
func lockAppendOnly(base, current string) error {
	baseLines := strings.Split(strings.TrimSuffix(base, "\n"), "\n")
	currentLines := strings.Split(strings.TrimSuffix(current, "\n"), "\n")
	if base == "" {
		return nil
	}
	if len(currentLines) < len(baseLines) {
		return errLockShrunk
	}
	for i, line := range baseLines {
		if currentLines[i] != line {
			return errLockEdited
		}
	}
	return nil
}

type lockError string

func (e lockError) Error() string { return string(e) }

const (
	errLockShrunk lockError = "published_revisions.lock lost a published line"
	errLockEdited lockError = "published_revisions.lock edited a published line"
)

func TestLockAppendOnlyCheckerCatchesEveryRewrite(t *testing.T) {
	base := "2026.10.1 sha256:" + strings.Repeat("a", 64) + "\n2026.11.1 sha256:" + strings.Repeat("b", 64) + "\n"
	appended := base + "2026.12.1 sha256:" + strings.Repeat("c", 64) + "\n"
	if err := lockAppendOnly(base, appended); err != nil {
		t.Fatalf("append refused: %v", err)
	}
	if err := lockAppendOnly(base, base); err != nil {
		t.Fatalf("unchanged lock refused: %v", err)
	}
	for name, current := range map[string]string{
		"edited digest": strings.Replace(base, strings.Repeat("a", 64), strings.Repeat("d", 64), 1),
		"removed line":  "2026.10.1 sha256:" + strings.Repeat("a", 64) + "\n",
		"reordered":     "2026.11.1 sha256:" + strings.Repeat("b", 64) + "\n2026.10.1 sha256:" + strings.Repeat("a", 64) + "\n",
		"emptied":       "",
	} {
		if err := lockAppendOnly(base, current); err == nil {
			t.Errorf("%s: rewrite accepted", name)
		}
	}
}

// gitShow returns the lock as it is at ref, or false when ref does not resolve.
func gitShow(ref string) (string, bool) {
	// #nosec G204 -- ref is built from the fixed forms in the caller.
	out, err := exec.Command("git", "show", ref+":internal/mdm/baseline/published_revisions.lock").Output()
	return string(out), err == nil
}

func gitOutput(args ...string) (string, bool) {
	// #nosec G204 -- every argument is a fixed literal from the callers.
	out, err := exec.Command("git", args...).Output()
	return strings.TrimSpace(string(out)), err == nil
}

// TestPublishedRevisionsLockOnlyAppendsAgainstMain compares the working lock
// with the lock at the merge-base with origin/main, at origin/main, at HEAD^ and
// at HEAD (the pre-commit baseline). Every line already there must be
// unchanged and in place. History counts as present only when HEAD^ resolves
// or the merge-base differs from HEAD; a shallow checkout fails here, loudly,
// rather than comparing the lock with itself.
func TestPublishedRevisionsLockOnlyAppendsAgainstMain(t *testing.T) {
	if inside, ok := gitOutput("rev-parse", "--is-inside-work-tree"); !ok || inside != "true" {
		t.Fatal("published_revisions.lock append-only check needs a git checkout: run it from the repository (CI checkout needs fetch-depth: 0)")
	}
	head, headOK := gitOutput("rev-parse", "--verify", "-q", "HEAD")
	refs := map[string]string{}
	history := false
	if base, ok := gitOutput("merge-base", "HEAD", "origin/main"); ok && base != "" {
		refs["merge-base with origin/main"] = base
		// A merge-base equal to HEAD is HEAD itself: no history to compare with.
		history = history || (headOK && base != head)
	}
	for name, ref := range map[string]string{"origin/main": "origin/main", "main": "main", "HEAD^": "HEAD^"} {
		if _, ok := gitOutput("rev-parse", "--verify", "-q", ref); ok {
			refs[name] = ref
			history = history || name == "HEAD^"
		}
	}
	if !history {
		t.Fatal("no history to compare the published lock with (HEAD^ does not resolve and the merge-base with origin/main is HEAD or missing): the checkout is shallow, use fetch-depth: 0")
	}
	if headOK && head != "" {
		refs["HEAD"] = "HEAD"
	}
	for name, ref := range refs {
		previous, ok := gitShow(ref)
		if !ok {
			continue // the lock did not exist at that ref yet: nothing to preserve
		}
		if err := lockAppendOnly(previous, publishedRevisionsLock); err != nil {
			t.Errorf("against %s: %v", name, err)
		}
	}
}
