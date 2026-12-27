package config_test

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var publishedDocsRefusals = []struct {
	name         string
	markdownOnly bool // "#123" is also a colour in a diagram
	pattern      *regexp.Regexp
	sample       string
}{
	{"an internal task id", false, regexp.MustCompile(`\bBM[A-Z]-\d+`), "see BMC-0044.04"},
	{"an acceptance criterion id", false, regexp.MustCompile(`\bAC\d+\b`), "## AC4 explanation"},
	{"an issue number", true, regexp.MustCompile(`(^|[\s(\[])#\d{3,}\b`), "implemented (#1084)"},
	{"a control character", false, regexp.MustCompile(`[\x00-\x08\x0b-\x1f\x7f]`), "see \x00C for these gaps"},
	{"a link into a private repository", false, regexp.MustCompile(`(github|githubusercontent)\.com/m7kni/`), "https://github.com/m7kni/example/issues/1"},
}

// publishedDocsPublicSource matches approved public GitHub links: the signing
// service front page or a file on main, and the exact inline Markdown link to
// the Linux agent's recovery section. Every other link under m7kni is refused.
var publishedDocsPublicSource = regexp.MustCompile(
	`https://github\.com/m7kni/brewmdm-signing-service(/blob/main/|\))` +
		`|\]\(https://github\.com/m7kni/brewmdm-linux-agent/blob/main/docs/enrol\.md#start-again\)`,
)

func withoutPublicSource(line string) string {
	return publishedDocsPublicSource.ReplaceAllString(line, "")
}

// publishedDocsLink finds a Markdown link or reference definition that names
// another file rather than a URL or an anchor.
var publishedDocsLink = regexp.MustCompile(`(?:\]\(|^\[[^\]]+\]: )([^)\s#:]+)[)#\s]`)

var publishedDocsEntry = regexp.MustCompile(`"([^"]+(?:\.(?:md|csv|svg|json)|/\*))"`)

// publishedDocs lists the files docs.toml puts on the public site: every
// navigation entry and every publish glob.
func publishedDocs(t *testing.T, repository fs.FS) []string {
	t.Helper()
	raw, err := fs.ReadFile(repository, "docs.toml")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for line := range strings.Lines(string(raw)) {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			lines = append(lines, line)
		}
	}
	manifest := strings.Join(lines, "")
	_, publish, found := strings.Cut(manifest, "\npublish = [")
	publish, _, closed := strings.Cut(publish, "\n]")
	_, navigation, hasNavigation := strings.Cut(manifest, "[[site.nav]]")
	if !found || !closed || !hasNavigation {
		t.Fatal("docs.toml no longer has a publish list followed by navigation; teach publishedDocs the new shape")
	}
	var files []string
	for _, entry := range publishedDocsEntry.FindAllStringSubmatch(publish+navigation, -1) {
		matches, err := fs.Glob(repository, path.Join("docs", entry[1]))
		if err != nil || len(matches) == 0 {
			t.Fatalf("docs.toml publishes %q, which matches no file: %v", entry[1], err)
		}
		files = append(files, matches...)
	}
	slices.Sort(files)
	return slices.Compact(files)
}

// TestPublishedDocsCarryNoInternalReferences keeps work-tracking detail and
// links a reader cannot open off the public documentation site.
func TestPublishedDocsCarryNoInternalReferences(t *testing.T) {
	t.Parallel()
	for _, refusal := range publishedDocsRefusals {
		if !refusal.pattern.MatchString(withoutPublicSource(refusal.sample)) {
			t.Fatalf("the pattern for %s no longer matches %q", refusal.name, refusal.sample)
		}
	}
	private := regexp.MustCompile(`github\.com/m7kni/`)
	for link, refused := range map[string]bool{
		"[a](https://github.com/m7kni/brewmdm-signing-service)":                                         false,
		"[a](https://github.com/m7kni/brewmdm-signing-service/blob/main/LICENSE)":                       false,
		"[a](https://github.com/m7kni/brewmdm-signing-service/issues/1)":                                true,
		"[a](https://github.com/m7kni/brewmdm-signing-service-example)":                                 true,
		"[a](https://github.com/m7kni/brewmdm-control-plane/blob/main/LICENSE)":                         true,
		"[a](https://github.com/m7kni/brewmdm-linux-agent/blob/main/docs/enrol.md#start-again)":         false,
		"[a](https://github.com/m7kni/brewmdm-linux-agent/blob/main/docs/other.md#start-again)":         true,
		"[a](https://github.com/m7kni/brewmdm-linux-agent/blob/main/docs/enrol.md#start-again-extra)":   true,
		"[a](https://github.com/m7kni/brewmdm-linux-agent-example/blob/main/docs/enrol.md#start-again)": true,
		"[a](https://github.com/m7kni/brewmdm-linux-agent/issues/1)":                                    true,
		"https://github.com/m7kni/brewmdm-linux-agent/blob/main/docs/enrol.md#start-again":              true,
	} {
		if private.MatchString(withoutPublicSource(link)) != refused {
			t.Errorf("link %q: refused is not %t", link, refused)
		}
	}
	repository := openDocumentationRepository(t)
	files := publishedDocs(t, repository)
	for _, want := range []string{"docs/index.md", "docs/operator-guide.md", "docs/api/reference/index.md"} {
		if !slices.Contains(files, want) {
			t.Fatalf("published file list is missing %s", want)
		}
	}
	for _, name := range files {
		content, err := fs.ReadFile(repository, name)
		if err != nil {
			t.Fatal(err)
		}
		number := 0
		for line := range strings.Lines(string(content)) {
			number++
			if path.Ext(name) == ".md" {
				// A file the site does not publish is reachable only in the
				// private repository.
				for _, link := range publishedDocsLink.FindAllStringSubmatch(line, -1) {
					if !slices.Contains(files, path.Join(path.Dir(name), link[1])) {
						t.Errorf("%s:%d links to %q, which the site does not publish: say it in words.", name, number, link[1])
					}
				}
			}
			for _, refusal := range publishedDocsRefusals {
				if refusal.markdownOnly && path.Ext(name) != ".md" {
					continue
				}
				if found := refusal.pattern.FindString(withoutPublicSource(line)); found != "" {
					t.Errorf("%s:%d carries %s: %q. The site is public: say it in words.", name, number, refusal.name, strings.TrimSpace(found))
				}
			}
		}
	}
}
