package config_test

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	decisionDate = regexp.MustCompile(`(?m)^Decided (\d{4}-\d{2}-\d{2})\.$`)
	// A Markdown link to a file or a heading on this site.
	decisionLink = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	// A repository path named in words: the public site cannot link to code.
	decisionPath = regexp.MustCompile("`((?:\\.github|cmd|db|docs|internal|reference|web|workers)/[^`\\s]+)`")
	headingSlug  = regexp.MustCompile(`[^a-z0-9 _-]+`)
)

func headingAnchors(page string) []string {
	var anchors []string
	for line := range strings.Lines(page) {
		if title, found := strings.CutPrefix(line, "#"); found {
			title = strings.ToLower(strings.TrimSpace(strings.TrimLeft(title, "#")))
			anchors = append(anchors, strings.ReplaceAll(headingSlug.ReplaceAllString(title, ""), " ", "-"))
		}
	}
	return anchors
}

// TestDecisionsPage fails when an entry on docs/decisions.md has no date, or
// when a link or repository path on the page leads nowhere.
func TestDecisionsPage(t *testing.T) {
	t.Parallel()

	repo := openDocumentationRepository(t)
	const name = "docs/decisions.md"
	raw, err := fs.ReadFile(repo, name)
	if err != nil {
		t.Fatal(err)
	}
	page := string(raw)

	// Every level-three heading is one entry. A level-two heading is a subject
	// and ends the entry before it.
	entries := map[string]string{}
	var title string
	for line := range strings.Lines(page) {
		switch {
		case strings.HasPrefix(line, "### "):
			title = strings.TrimSpace(strings.TrimPrefix(line, "### "))
			entries[title] = ""
		case strings.HasPrefix(line, "## "):
			title = ""
		case title != "":
			entries[title] += line
		}
	}
	if len(entries) == 0 {
		t.Fatalf("%s has no entries", name)
	}
	for title, body := range entries {
		date := decisionDate.FindStringSubmatch(body)
		if date == nil {
			t.Errorf("%s: %q has no \"Decided YYYY-MM-DD.\" line", name, title)
		} else if _, err := time.Parse(time.DateOnly, date[1]); err != nil {
			t.Errorf("%s: %q has a date that does not exist: %s", name, title, date[1])
		}
	}

	for _, link := range decisionLink.FindAllStringSubmatch(page, -1) {
		if strings.Contains(link[1], "://") {
			continue
		}
		file, anchor, _ := strings.Cut(link[1], "#")
		target := name
		if file != "" {
			target = path.Join(path.Dir(name), file)
		}
		content, err := fs.ReadFile(repo, target)
		if err != nil {
			t.Errorf("%s links to %q, which does not exist: %v", name, link[1], err)
			continue
		}
		if anchor != "" && !slices.Contains(headingAnchors(string(content)), anchor) {
			t.Errorf("%s links to %q, but %s has no such heading", name, link[1], target)
		}
	}
	for _, named := range decisionPath.FindAllStringSubmatch(page, -1) {
		if _, err := fs.Stat(repo, strings.TrimSuffix(named[1], "/")); err != nil {
			t.Errorf("%s names %q, which does not exist: %v", name, named[1], err)
		}
	}
}
