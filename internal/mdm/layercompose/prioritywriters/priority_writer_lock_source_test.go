// Package prioritywriters holds one test and no code. The test reads every Go file under
// internal/ and cmd/ to check each writer of the layer group priority values. It lives apart
// from the layercompose package so that package's database tests do not depend on every Go file
// in the repository, which would rerun them on any change anywhere.
package prioritywriters

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
)

var (
	// priorityTableReference matches the priority table with an optional
	// (optionally quoted) schema prefix, an optionally quoted name and an
	// optional alias. RE2 backtracks past the alias when the word after the
	// table is SET itself, so an unaliased UPDATE still matches.
	priorityTableReference = "(?:\"?public\"?\\s*\\.\\s*)?\"?mdm_layer_group_priorities\"?(?:\\s+(?:AS\\s+)?(?:[a-z_][a-z0-9_]*))?"
	// priorityUpdatePattern captures the SET list of a plain UPDATE and of an
	// INSERT ... ON CONFLICT ... DO UPDATE upsert on the priority table, both
	// bounded to one backtick-quoted SQL string.
	priorityUpdatePattern = regexp.MustCompile("(?is)(?:\\bUPDATE\\s+" + priorityTableReference + "\\s+SET|\\bINSERT\\s+INTO\\s+" + priorityTableReference + "[^`]*?\\bON\\s+CONFLICT\\b[^`]*?\\bDO\\s+UPDATE\\s+SET)\\s+([^`]*)")
	// priorityValueSetPattern matches an assignment to priority or
	// priority_revision, optionally alias-qualified or quoted.
	priorityValueSetPattern  = regexp.MustCompile(`(?i)(^|[\s,(])(?:[a-z_][a-z0-9_]*\s*\.\s*)?"?(priority|priority_revision)"?\s*=`)
	priorityRowForUpdateText = regexp.MustCompile(`(?is)FROM\s+mdm_layer_group_priorities\s+WHERE\s+group_id=\$1\s+FOR\s+UPDATE`)
)

// TestPriorityValueWritersLockThePriorityRowForUpdate keeps the claim fence's
// FOR KEY SHARE sufficient: every UPDATE, or INSERT ... ON CONFLICT ... DO
// UPDATE, that sets priority or priority_revision must follow an explicit
// priority-row FOR UPDATE in the same function, because the write's own FOR
// NO KEY UPDATE does not conflict with KEY SHARE (claim_fence.go).
func TestPriorityValueWritersLockThePriorityRowForUpdate(t *testing.T) {
	t.Parallel()
	writers := 0
	for _, root := range []string{"../../../../internal", "../../../../cmd"} {
		tree := os.DirFS(root)
		err := fs.WalkDir(tree, ".", func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			raw, err := fs.ReadFile(tree, path)
			if err != nil {
				return err
			}
			source := string(raw)
			// Both UPDATE and INSERT must name the table. Match on the original
			// source below so byte offsets and quoted names stay intact.
			if !strings.Contains(strings.ToLower(source), "mdm_layer_group_") {
				return nil
			}
			for _, match := range priorityUpdatePattern.FindAllStringSubmatchIndex(source, -1) {
				if !priorityValueSetPattern.MatchString(source[match[2]:match[3]]) {
					continue
				}
				writers++
				start := strings.LastIndex(source[:match[0]], "\nfunc ")
				if start < 0 {
					start = 0
				}
				if !priorityRowForUpdateText.MatchString(source[start:match[0]]) {
					t.Errorf("%s/%s: UPDATE of priority values at byte %d is not preceded by a priority-row FOR UPDATE in its function", root, path, match[0])
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if writers == 0 {
		t.Fatal("no priority value writer found; the scan no longer observes SetGroupPriority")
	}
}
