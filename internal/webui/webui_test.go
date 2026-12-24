//go:build console_bundle

package webui_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/webui"
	"golang.org/x/net/html"
)

// entryScriptBudget is a regression guard for the uncompressed entry script.
const entryScriptBudget = 600000

const expectedPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func TestEntryScriptStaysWithinBudget(t *testing.T) {
	handler, err := webui.Handler()
	if err != nil {
		t.Fatal(err)
	}
	index := httptest.NewRecorder()
	handler.ServeHTTP(index, httptest.NewRequest(http.MethodGet, "/", nil))
	if index.Code != http.StatusOK {
		t.Fatalf("index status = %d", index.Code)
	}
	doc, err := html.Parse(strings.NewReader(index.Body.String()))
	if err != nil {
		t.Fatal(err)
	}
	var sources []string
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "script" {
			var kind, src string
			for _, attr := range node.Attr {
				switch attr.Key {
				case "type":
					kind = attr.Val
				case "src":
					src = attr.Val
				}
			}
			if kind == "module" {
				sources = append(sources, src)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(doc)
	if len(sources) != 1 || !strings.HasPrefix(sources[0], "/assets/") {
		t.Fatalf("expected one local module entry script, got %q", sources)
	}
	asset := httptest.NewRecorder()
	handler.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, sources[0], nil))
	if asset.Code != http.StatusOK {
		t.Fatalf("entry script %s status = %d", sources[0], asset.Code)
	}
	if size := asset.Body.Len(); size > entryScriptBudget {
		t.Errorf("entry script %s is %d bytes, exceeds %d-byte budget", sources[0], size, entryScriptBudget)
	} else {
		t.Logf("entry script %s is %d bytes", sources[0], size)
	}
}

// Budgets for all the JavaScript the console document loads before sign-in: the
// entry script and every module preload.
const (
	initialScriptBudget     = 1_000_000
	initialScriptGzipBudget = 320_000
)

// The admin client's chunk, and not the protocol limit chunks named after it.
var adminClientChunk = regexp.MustCompile(`^/assets/admin-api-[A-Za-z0-9_-]{8}\.js$`)

func TestInitialScriptsStayWithinBudget(t *testing.T) {
	handler, err := webui.Handler()
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) []byte {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d", path, response.Code)
		}
		return response.Body.Bytes()
	}
	doc, err := html.Parse(bytes.NewReader(get("/")))
	if err != nil {
		t.Fatal(err)
	}
	var sources []string
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		attrs := map[string]string{}
		for _, attr := range node.Attr {
			attrs[attr.Key] = attr.Val
		}
		switch {
		case node.Type != html.ElementNode:
		case node.Data == "script" && attrs["src"] != "":
			sources = append(sources, attrs["src"])
		case node.Data == "link" && attrs["rel"] == "modulepreload":
			sources = append(sources, attrs["href"])
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(doc)
	total, compressed := 0, 0
	for _, source := range sources {
		if adminClientChunk.MatchString(source) {
			t.Errorf("the admin client %s is loaded before sign-in", source)
		}
		body := get(source)
		var buffer bytes.Buffer
		writer := gzip.NewWriter(&buffer)
		if _, err := writer.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d bytes, %d gzipped", source, len(body), buffer.Len())
		total += len(body)
		compressed += buffer.Len()
	}
	t.Logf("initial JavaScript: %d files, %d bytes, %d gzipped", len(sources), total, compressed)
	if total > initialScriptBudget || compressed > initialScriptGzipBudget {
		t.Errorf("initial JavaScript is %d bytes (%d gzipped), budget %d (%d)",
			total, compressed, initialScriptBudget, initialScriptGzipBudget)
	}
}

func TestHandlerSetsSecurityHeaders(t *testing.T) {
	handler, err := webui.Handler()
	if err != nil {
		t.Fatal(err)
	}
	assets, err := filepath.Glob("dist/assets/*.js")
	if err != nil || len(assets) == 0 {
		t.Fatalf("embedded assets: %v, %v", assets, err)
	}
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/", 200}, {"GET", "/fleet/devices", 200},
		{"GET", "/assets/" + filepath.Base(assets[0]), 200},
		{"GET", "/assets/missing.js", 404}, {"POST", "/", 405},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			r := httptest.NewRecorder()
			handler.ServeHTTP(r, httptest.NewRequest(tc.method, tc.path, nil))
			if r.Code != tc.status {
				t.Errorf("status = %d, want %d", r.Code, tc.status)
			}
			for name, want := range map[string]string{"Content-Security-Policy": expectedPolicy, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin"} {
				if got := r.Header().Get(name); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
		})
	}
}

func TestPlaywrightFixtureSendsTheSamePolicy(t *testing.T) {
	fixture, err := os.ReadFile("../../web/e2e/fixtures/p1-wire-server.mjs")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := webui.Handler()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRecorder()
	handler.ServeHTTP(r, httptest.NewRequest("GET", "/", nil))
	policy := r.Header().Get("Content-Security-Policy")
	assignment := regexp.MustCompile(`'Content-Security-Policy':\s*"([^"]*)"`).FindStringSubmatch(string(fixture))
	if policy == "" || len(assignment) != 2 || assignment[1] != policy {
		t.Fatal("preview fixture policy differs from served policy")
	}
}

func TestHandlerServesEmbeddedShellAndSPAFallback(t *testing.T) {
	t.Parallel()

	handler, err := webui.Handler()
	if err != nil {
		t.Fatalf("Handler() error = %v", err)
	}
	for _, path := range []string{"/", "/devices/example", "/fleet/mdm-profiles", "/system/mdm-onboarding", "/software/packages/formula~python@3.12", "/packages/formula~openssl@1.1"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Errorf("GET %s status = %d", path, recorder.Code)
		}
		if !strings.Contains(recorder.Body.String(), `<div id="root"></div>`) {
			t.Errorf("GET %s did not serve SPA shell", path)
		}
	}
}

func TestHandlerScopesSPAFallbackToClientRoutes(t *testing.T) {
	t.Parallel()

	handler, err := webui.Handler()
	if err != nil {
		t.Fatalf("Handler() error = %v", err)
	}
	for _, requestPath := range []string{
		"/api/v1/not-a-route",
		"/api/v1/missing.json",
		"/agent/v1/not-a-route",
		"/mdm/profiles",
		"/mdm/onboarding",
		"/healthz/not-a-route",
		"/readyz/not-a-route",
		"/missing.txt",
		"/favicon.ico",
		"/.well-known/missing",
	} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, requestPath, nil))
		if recorder.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want %d", requestPath, recorder.Code, http.StatusNotFound)
		}
		if strings.Contains(recorder.Body.String(), `<div id="root"></div>`) {
			t.Errorf("GET %s unexpectedly served SPA shell", requestPath)
		}
	}
}

func TestHandlerServesCompressedAssetsWhenAccepted(t *testing.T) {
	t.Parallel()

	handler, err := webui.Handler()
	if err != nil {
		t.Fatalf("Handler() error = %v", err)
	}
	index := httptest.NewRecorder()
	handler.ServeHTTP(index, httptest.NewRequest(http.MethodGet, "/", nil))
	match := regexp.MustCompile(`<script[^>]*\ssrc="(/assets/[^"]+\.js)"`).FindStringSubmatch(index.Body.String())
	if len(match) != 2 {
		t.Fatalf("no entry script in embedded index: %q", index.Body.String())
	}
	assetPath := match[1]
	embedded, err := fs.ReadFile(os.DirFS("dist"), strings.TrimPrefix(assetPath, "/"))
	if err != nil {
		t.Fatal(err)
	}
	if len(embedded) <= 1024 {
		t.Fatalf("entry script is only %d bytes", len(embedded))
	}
	serve := func(method, target string, header map[string]string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, target, nil)
		for name, value := range header {
			request.Header.Set(name, value)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	const immutable = "public, max-age=31536000, immutable"
	requireAssetHeaders := func(t *testing.T, r *httptest.ResponseRecorder) {
		t.Helper()
		if got := r.Header().Get("Vary"); got != "Accept-Encoding" {
			t.Errorf("Vary = %q, want Accept-Encoding", got)
		}
		if got := r.Header().Get("Cache-Control"); got != immutable {
			t.Errorf("Cache-Control = %q, want %q", got, immutable)
		}
		if got := r.Header().Get("Content-Security-Policy"); got != expectedPolicy {
			t.Errorf("Content-Security-Policy = %q", got)
		}
		if got := r.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q", got)
		}
	}
	requireIdentity := func(t *testing.T, r *httptest.ResponseRecorder) {
		t.Helper()
		if r.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", r.Code)
		}
		if got := r.Header().Get("Content-Encoding"); got != "" {
			t.Errorf("Content-Encoding = %q, want none", got)
		}
		if !bytes.Equal(r.Body.Bytes(), embedded) {
			t.Errorf("identity body differs from the embedded bytes (%d vs %d)", r.Body.Len(), len(embedded))
		}
		requireAssetHeaders(t, r)
	}

	t.Run("gzip accepted", func(t *testing.T) {
		for _, accept := range []string{"gzip", "gzip, deflate, br", "deflate, GZIP;q=0.5", "br;q=1.0, gzip;q=0.1"} {
			r := serve(http.MethodGet, assetPath, map[string]string{"Accept-Encoding": accept})
			if r.Code != http.StatusOK {
				t.Fatalf("%q status = %d, want 200", accept, r.Code)
			}
			if got := r.Header().Get("Content-Encoding"); got != "gzip" {
				t.Fatalf("%q Content-Encoding = %q, want gzip", accept, got)
			}
			if got := r.Header().Get("Content-Type"); !strings.Contains(got, "javascript") {
				t.Errorf("%q Content-Type = %q, want JavaScript", accept, got)
			}
			if got := r.Header().Get("Content-Length"); got != strconv.Itoa(r.Body.Len()) {
				t.Errorf("%q Content-Length = %q, body is %d bytes", accept, got, r.Body.Len())
			}
			if r.Body.Len() >= len(embedded) {
				t.Errorf("%q compressed body is %d bytes, not smaller than %d", accept, r.Body.Len(), len(embedded))
			}
			requireAssetHeaders(t, r)
			reader, err := gzip.NewReader(bytes.NewReader(r.Body.Bytes()))
			if err != nil {
				t.Fatalf("%q body is not gzip: %v", accept, err)
			}
			plain, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(plain, embedded) {
				t.Errorf("%q gunzipped body differs from the embedded bytes", accept)
			}
		}
	})
	t.Run("gzip not accepted", func(t *testing.T) {
		for _, header := range []map[string]string{
			nil,
			{"Accept-Encoding": "identity"},
			{"Accept-Encoding": "br, deflate"},
			{"Accept-Encoding": "gzip;q=0"},
			{"Accept-Encoding": "gzip; q=0.0, br"},
		} {
			requireIdentity(t, serve(http.MethodGet, assetPath, header))
		}
	})
	t.Run("range request stays identity", func(t *testing.T) {
		r := serve(http.MethodGet, assetPath, map[string]string{"Accept-Encoding": "gzip", "Range": "bytes=0-9"})
		if r.Code != http.StatusPartialContent {
			t.Fatalf("status = %d, want 206", r.Code)
		}
		if got := r.Header().Get("Content-Encoding"); got != "" {
			t.Errorf("Content-Encoding = %q, want none", got)
		}
		if !bytes.Equal(r.Body.Bytes(), embedded[:10]) {
			t.Errorf("range body = %q, want first ten embedded bytes", r.Body.Bytes())
		}
		requireAssetHeaders(t, r)
	})
	t.Run("head with gzip", func(t *testing.T) {
		get := serve(http.MethodGet, assetPath, map[string]string{"Accept-Encoding": "gzip"})
		r := serve(http.MethodHead, assetPath, map[string]string{"Accept-Encoding": "gzip"})
		if r.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", r.Code)
		}
		if got := r.Header().Get("Content-Encoding"); got != "gzip" {
			t.Errorf("Content-Encoding = %q, want gzip", got)
		}
		if got := r.Header().Get("Content-Length"); got != strconv.Itoa(get.Body.Len()) {
			t.Errorf("Content-Length = %q, want %d", got, get.Body.Len())
		}
		if r.Body.Len() != 0 {
			t.Errorf("HEAD body is %d bytes, want none", r.Body.Len())
		}
		requireAssetHeaders(t, r)
	})
	t.Run("small and uncompressible assets are served as stored", func(t *testing.T) {
		fonts, _ := filepath.Glob("dist/assets/*.woff2")
		for _, font := range fonts {
			r := serve(http.MethodGet, "/assets/"+filepath.Base(font), map[string]string{"Accept-Encoding": "gzip"})
			if got := r.Header().Get("Content-Encoding"); got != "" {
				t.Errorf("%s Content-Encoding = %q, want none", font, got)
			}
		}
	})
	t.Run("missing asset", func(t *testing.T) {
		r := serve(http.MethodGet, "/assets/missing.js", map[string]string{"Accept-Encoding": "gzip"})
		if r.Code != http.StatusNotFound {
			t.Errorf("status = %d, want 404", r.Code)
		}
		if got := r.Header().Get("Content-Encoding"); got != "" {
			t.Errorf("Content-Encoding = %q, want none", got)
		}
	})
}

func TestHandlerDoesNotTurnMissingAssetsIntoHTML(t *testing.T) {
	t.Parallel()

	handler, err := webui.Handler()
	if err != nil {
		t.Fatalf("Handler() error = %v", err)
	}
	for _, requestPath := range []string{"/assets/missing.js", "/assets/nested/missing.js"} {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, requestPath, nil))
		if recorder.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want %d", requestPath, recorder.Code, http.StatusNotFound)
		}
	}
}
