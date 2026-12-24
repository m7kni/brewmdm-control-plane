package webui

import (
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

const (
	enrolmentPage   = "/enrol"
	enrolmentAssets = "/enrol-assets"
)

type enrolmentFile struct {
	body        []byte
	contentType string
}

// withEnrolmentBundle keeps stable names separate from the console's hashed
// assets. It never serves other files from the portal namespace.
func withEnrolmentBundle(dist fs.FS, console http.Handler) (http.Handler, error) {
	files := map[string]enrolmentFile{}
	for _, name := range []string{
		enrolmentPage,
		enrolmentAssets + "/portal.js",
		enrolmentAssets + "/portal.css",
		enrolmentAssets + "/space-grotesk-latin.woff2",
		enrolmentAssets + "/space-grotesk-latin-ext.woff2",
		enrolmentAssets + "/space-grotesk-vietnamese.woff2",
	} {
		embeddedName := strings.TrimPrefix(name, "/")
		contentType := "font/woff2"
		switch path.Ext(name) {
		case "":
			embeddedName = "enrol.html"
			contentType = "text/html; charset=utf-8"
		case ".js":
			contentType = "text/javascript; charset=utf-8"
		case ".css":
			contentType = "text/css; charset=utf-8"
		}
		body, err := fs.ReadFile(dist, embeddedName)
		if err != nil {
			return nil, fmt.Errorf("read embedded enrolment file %s: %w", embeddedName, err)
		}
		files[name] = enrolmentFile{body: body, contentType: contentType}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		file, ok := files[r.URL.EscapedPath()]
		if !ok && !isEnrolmentPath(r.URL.Path) && !isEnrolmentPath(path.Clean(r.URL.Path)) {
			console.ServeHTTP(w, r)
			return
		}
		setSecurityHeaders(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", file.contentType)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(file.body)
		}
	}), nil
}

func isEnrolmentPath(name string) bool {
	return name == enrolmentPage || strings.HasPrefix(name, enrolmentPage+"/") ||
		name == enrolmentAssets || strings.HasPrefix(name, enrolmentAssets+"/")
}
