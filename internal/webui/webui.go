// Package webui serves the compiled console and enrolment portal from the control-plane binary.
package webui

import (
	"bytes"
	"compress/gzip"
	"errors"
	"html"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// minCompressibleSize is the smallest asset worth compressing at build time of the handler.
const minCompressibleSize = 1024

// compressedAsset is one gzip-compressed embedded asset held in memory.
type compressedAsset struct {
	body        []byte
	contentType string
}

const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// ErrConsoleBundleMissing means this binary carries no console: the server refuses to start
// rather than serve a blank page. The release image builds with the console_bundle tag.
var ErrConsoleBundleMissing = errors.New("console bundle is not embedded: run just build-web and build with -tags console_bundle")

var (
	moduleScriptTag  = regexp.MustCompile(`<script\b[^>]*\btype="module"[^>]*>`)
	localAssetSource = regexp.MustCompile(`\b(?:src|href)="/(assets/[^"]+)"`)
)

// Handler serves the embedded web applications, or fails when a bundle is missing or broken.
func Handler() (http.Handler, error) {
	return HandlerWithFaro(config.Faro{})
}

// HandlerWithFaro limits the optional collector to the console document.
func HandlerWithFaro(faro config.Faro) (http.Handler, error) {
	dist, err := fs.Sub(embedded, "dist")
	if err != nil {
		return nil, errors.New("open embedded web application")
	}
	console, err := handlerFor(dist, faro)
	if err != nil {
		return nil, err
	}
	return withEnrolmentBundle(dist, console)
}

// validateBundle refuses a shell with no local module entry, or one naming an asset that is absent.
func validateBundle(dist fs.FS, index []byte) error {
	entry := false
	for _, tag := range moduleScriptTag.FindAll(index, -1) {
		if localAssetSource.Match(tag) {
			entry = true
			break
		}
	}
	if !entry {
		return errors.New("console bundle is broken: index.html has no local module entry script")
	}
	for _, match := range localAssetSource.FindAllSubmatch(index, -1) {
		if _, err := fs.Stat(dist, string(match[1])); err != nil {
			return errors.New("console bundle is broken: index.html names a missing asset")
		}
	}
	return nil
}

func handlerFor(dist fs.FS, faro config.Faro) (http.Handler, error) {
	index, err := fs.ReadFile(dist, "index.html")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrConsoleBundleMissing
	}
	if err != nil {
		return nil, errors.New("read embedded web application shell")
	}
	if err := validateBundle(dist, index); err != nil {
		return nil, err
	}
	policy := contentSecurityPolicy
	if faro.CollectorURL() != "" {
		if bytes.Count(index, []byte("</head>")) != 1 {
			return nil, errors.New("console bundle is broken: expected one document head")
		}
		meta := `<meta name="brewmdm-faro" content="` + html.EscapeString(faro.CollectorURL()) +
			`" data-environment="` + html.EscapeString(string(faro.Environment)) +
			`" data-version="` + html.EscapeString(faro.ReleaseVersion) +
			`" data-replay="` + strconv.FormatBool(faro.ReplayEnabled) + `">`
		index = bytes.Replace(index, []byte("</head>"), []byte(meta+"</head>"), 1)
		policy = strings.Replace(policy, "connect-src 'self';", "connect-src 'self' "+faro.Origin()+";", 1)
	}
	compressed, err := compressAssets(dist)
	if err != nil {
		return nil, err
	}
	assets := http.FileServer(http.FS(dist))
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		setSecurityHeaders(writer.Header())
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			writer.Header().Set("Cache-Control", "no-store")
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		clean := strings.TrimPrefix(path.Clean(request.URL.Path), "/")
		if strings.HasPrefix(clean, "assets/") {
			writer.Header().Add("Vary", "Accept-Encoding")
			if _, err := fs.Stat(dist, clean); err != nil {
				http.NotFound(writer, request)
				return
			}
			writer.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			if asset, ok := compressed[clean]; ok && request.Header.Get("Range") == "" && acceptsGzip(request.Header.Values("Accept-Encoding")) {
				writer.Header().Set("Content-Encoding", "gzip")
				writer.Header().Set("Content-Type", asset.contentType)
				writer.Header().Set("Content-Length", strconv.Itoa(len(asset.body)))
				writer.WriteHeader(http.StatusOK)
				if request.Method == http.MethodGet {
					_, _ = writer.Write(asset.body)
				}
				return
			}
			assets.ServeHTTP(writer, request)
			return
		}
		if !isClientRoute(clean) {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Cache-Control", "no-store")
		writer.Header().Set("Content-Security-Policy", policy)
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		writer.WriteHeader(http.StatusOK)
		if request.Method == http.MethodGet {
			_, _ = writer.Write(index)
		}
	}), nil
}

func setSecurityHeaders(header http.Header) {
	header.Set("Content-Security-Policy", contentSecurityPolicy)
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Cross-Origin-Opener-Policy", "same-origin")
}

// compressAssets gzips every large text asset under assets/ once, keyed by clean path.
// An asset whose compressed form is not smaller is left out and served as stored.
func compressAssets(dist fs.FS) (map[string]compressedAsset, error) {
	compressed := map[string]compressedAsset{}
	err := fs.WalkDir(dist, "assets", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		switch path.Ext(name) {
		case ".js", ".css", ".svg", ".json":
		default:
			return nil
		}
		raw, err := fs.ReadFile(dist, name)
		if err != nil {
			return err
		}
		if len(raw) <= minCompressibleSize {
			return nil
		}
		var buffer bytes.Buffer
		compressor, err := gzip.NewWriterLevel(&buffer, gzip.BestCompression)
		if err != nil {
			return err
		}
		if _, err := compressor.Write(raw); err != nil {
			return err
		}
		if err := compressor.Close(); err != nil {
			return err
		}
		if buffer.Len() >= len(raw) {
			return nil
		}
		compressed[name] = compressedAsset{body: buffer.Bytes(), contentType: mime.TypeByExtension(path.Ext(name))}
		return nil
	})
	if err != nil {
		return nil, errors.New("compress embedded web application assets")
	}
	return compressed, nil
}

// acceptsGzip reports whether any Accept-Encoding header lists gzip with a non-zero quality.
func acceptsGzip(values []string) bool {
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			fields := strings.Split(part, ";")
			if !strings.EqualFold(strings.TrimSpace(fields[0]), "gzip") {
				continue
			}
			quality := 1.0
			for _, parameter := range fields[1:] {
				key, number, found := strings.Cut(strings.TrimSpace(parameter), "=")
				if !found || !strings.EqualFold(strings.TrimSpace(key), "q") {
					continue
				}
				parsed, err := strconv.ParseFloat(strings.TrimSpace(number), 64)
				if err != nil {
					quality = 0
				} else {
					quality = parsed
				}
			}
			if quality > 0 {
				return true
			}
		}
	}
	return false
}

func isClientRoute(clean string) bool {
	if !strings.Contains(clean, "/") && path.Ext(clean) != "" {
		return false
	}
	for _, prefix := range []string{"api/", "agent/", "mdm/", ".well-known/", "healthz/", "readyz/"} {
		if strings.HasPrefix(clean, prefix) {
			return false
		}
	}
	return clean != "api" && clean != "agent" && clean != "mdm" && clean != ".well-known" && clean != "healthz" && clean != "readyz"
}
