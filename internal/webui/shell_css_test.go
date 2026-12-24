//go:build console_bundle

package webui_test

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/webui"
)

var stylesheetLink = regexp.MustCompile(`<link rel="stylesheet"[^>]*href="(/assets/[^"]+\.css)"`)

// The Orbit shell ships its Tailwind source directive in the package theme.
// Probe the embedded output to catch omitted container rules or navigation colours.
func TestEmbeddedStylesheetCarriesAppShellFrameUtilities(t *testing.T) {
	t.Parallel()

	handler, err := webui.Handler()
	if err != nil {
		t.Fatalf("Handler() error = %v", err)
	}
	serve := func(path string) string {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d", path, recorder.Code)
		}
		return recorder.Body.String()
	}
	links := stylesheetLink.FindAllStringSubmatch(serve("/"), -1)
	if len(links) == 0 {
		t.Fatal("embedded index.html links no stylesheet")
	}
	var stylesheet strings.Builder
	for _, link := range links {
		stylesheet.WriteString(serve(link[1]))
	}
	css := stylesheet.String()

	// Classes taken from the AppShell frame in @m7kni/ui: the shell root, the
	// sidebar aside and the content column. Selectors are escaped as Tailwind
	// emits them.
	for _, selector := range []string{
		`.h-dvh`,
		`.overflow-hidden`,
		`.\@4xl\/shell\:grid-cols-\[15\.25rem_minmax\(0\,1fr\)\]`,
		`.shrink-0`,
		`.flex-col`,
		`.flex-1`,
		`.border-b`,
		`.bg-nav`,
		`.bg-nav-selected`,
		`.text-on-nav-selected`,
		`.bg-action`,
		`.bg-surface`,
		`.bg-canvas`,
		`.items-center`,
		`.px-4`,
	} {
		if !regexp.MustCompile(regexp.QuoteMeta(selector) + `\s*[{,]`).MatchString(css) {
			t.Errorf("embedded stylesheet lacks the AppShell utility %s", selector)
		}
	}
}
