package httpapi

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

const declarationUploadPath = "/api/v1/mdm/declarations/upload"

var declarationUploadSession = declarationRouteSessions{session: auth.Session{ID: "44444444-4444-4444-8444-444444444444", UserID: "55555555-5555-4555-8555-555555555555", Scope: authz.GeneralSession}}

type declarationUploadPart struct {
	name, filename, contentType string
	headers                     map[string]string
	body                        []byte
}

func declarationUploadMetadata(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	input := map[string]any{
		"class": "asset", "type": "com.apple.asset.data", "identifier": "com.example.upload",
		"payload": base64.StdEncoding.EncodeToString([]byte("{}")), "enrolmentIds": []string{"22222222-2222-4222-8222-222222222222"},
	}
	for key, value := range fields {
		if value == nil {
			delete(input, key)
			continue
		}
		input[key] = value
	}
	data, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func declarationUploadBody(t *testing.T, parts []declarationUploadPart) (string, []byte) {
	t.Helper()
	var buffer bytes.Buffer
	writer := multipart.NewWriter(&buffer)
	for _, part := range parts {
		header := textproto.MIMEHeader{}
		disposition := "form-data; name=\"" + part.name + "\""
		if part.filename != "" {
			disposition += "; filename=\"" + part.filename + "\""
		}
		header.Set("Content-Disposition", disposition)
		if part.contentType != "" {
			header.Set("Content-Type", part.contentType)
		}
		for key, value := range part.headers {
			header.Set(key, value)
		}
		target, err := writer.CreatePart(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := target.Write(part.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return writer.FormDataContentType(), buffer.Bytes()
}

func declarationUploadRequest(contentType string, body []byte) *http.Request {
	request := declarationRouteRequest(declarationUploadPath, "")
	request.Body = httptestBody(body)
	request.ContentLength = int64(len(body))
	request.Header.Set("Content-Type", contentType)
	return request
}

func httptestBody(body []byte) *readCloser { return &readCloser{bytes.NewReader(body)} }

type readCloser struct{ *bytes.Reader }

func (readCloser) Close() error { return nil }

func declarationUploadRouter(t *testing.T, sessions declarationRouteSessions) (http.Handler, *declarationRouteMutationSpy) {
	t.Helper()
	spy := &declarationRouteMutationSpy{}
	router := chi.NewRouter()
	if err := MountMDMDeclarationRoutes(router, MDMDeclarationRoutesConfig{Sessions: sessions, Authority: declarationRouteAuthority{}, Service: spy, ExpectedOrigin: "https://control.example.test"}); err != nil {
		t.Fatal(err)
	}
	return router, spy
}

func randomUploadBytes(t *testing.T, size int) []byte {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestMDMDeclarationUploadPassesLargeFileToSave(t *testing.T) {
	t.Parallel()
	router, spy := declarationUploadRouter(t, declarationUploadSession)
	// Larger than the JSON route's whole request budget, so only the binary
	// route can carry it.
	archive := randomUploadBytes(t, 3<<20)
	contentType, body := declarationUploadBody(t, []declarationUploadPart{
		{name: "declaration", body: declarationUploadMetadata(t, map[string]any{"displayName": "Service archive"})},
		{name: "file", filename: "service.zip", contentType: "application/zip", body: archive},
	})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, declarationUploadRequest(contentType, body))
	if response.Code != http.StatusOK || spy.save != 1 {
		t.Fatalf("binary upload = HTTP %d with %d saves, want 200 with one save (body %s)", response.Code, spy.save, response.Body)
	}
	saved := spy.savedRequests[0]
	if saved.Asset == nil || saved.Asset.ContentType != "application/zip" || !bytes.Equal(saved.Asset.Content, archive) {
		t.Fatal("binary upload did not pass the exact file and media type to the save")
	}
	if saved.DeclarationClass != "asset" || saved.DeclarationType != "com.apple.asset.data" || saved.Identifier != "com.example.upload" ||
		string(saved.Payload) != "{}" || len(saved.EnrolmentIDs) != 1 || saved.DisplayName != "Service archive" || saved.DeclarationID != "" {
		t.Fatalf("binary upload changed the declaration fields: %+v", saved)
	}

	// A replacement names the declaration and needs no new target.
	replacement := randomUploadBytes(t, 2<<20)
	contentType, body = declarationUploadBody(t, []declarationUploadPart{
		{name: "declaration", body: declarationUploadMetadata(t, map[string]any{"declarationId": "11111111-1111-4111-8111-111111111111", "enrolmentIds": []string{}})},
		{name: "file", filename: "service-v2.zip", contentType: "application/zip", body: replacement},
	})
	response = httptest.NewRecorder()
	router.ServeHTTP(response, declarationUploadRequest(contentType, body))
	if response.Code != http.StatusOK || spy.save != 2 || spy.savedRequests[1].DeclarationID != "11111111-1111-4111-8111-111111111111" || !bytes.Equal(spy.savedRequests[1].Asset.Content, replacement) {
		t.Fatalf("binary replacement = HTTP %d, want 200 carrying the declaration and new file", response.Code)
	}
}

func TestMDMDeclarationUploadEnforcesContentSpecificLimits(t *testing.T) {
	t.Parallel()
	declarationUploadBoundedBytes, declarationUploadArchiveBytes := declarationAssetLimits(t)
	router, spy := declarationUploadRouter(t, declarationUploadSession)
	send := func(t *testing.T, kind, media string, size int) int {
		t.Helper()
		contentType, body := declarationUploadBody(t, []declarationUploadPart{
			{name: "declaration", body: declarationUploadMetadata(t, map[string]any{"type": kind})},
			{name: "file", filename: "asset", contentType: media, body: bytes.Repeat([]byte{'a'}, size)},
		})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, declarationUploadRequest(contentType, body))
		return response.Code
	}
	for _, test := range []struct {
		name, kind, media string
		limit             int
	}{
		{"archive", "com.apple.asset.data", "application/zip", declarationUploadArchiveBytes},
		{"octet-stream", "com.apple.asset.data", "application/octet-stream", declarationUploadArchiveBytes},
		{"property list", "com.apple.asset.data", "application/x-plist", declarationUploadBoundedBytes},
		{"text", "com.apple.asset.data", "text/plain; charset=utf-8", declarationUploadBoundedBytes},
		{"credential", "com.apple.asset.credential.userpassword", "application/json", declarationUploadBoundedBytes},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := spy.save
			if got := send(t, test.kind, test.media, test.limit); got != http.StatusOK || spy.save != before+1 {
				t.Fatalf("file at the %d byte limit = HTTP %d, want 200", test.limit, got)
			}
			if got := send(t, test.kind, test.media, test.limit+1); got != http.StatusBadRequest || spy.save != before+1 {
				t.Fatalf("file one byte over the %d byte limit = HTTP %d, want 400 without a save", test.limit, got)
			}
		})
	}
}

func TestMDMDeclarationUploadRefusesMalformedEnvelopes(t *testing.T) {
	t.Parallel()
	metadata := declarationUploadMetadata(t, nil)
	file := declarationUploadPart{name: "file", filename: "data.bin", contentType: "application/octet-stream", body: []byte("fixture bytes")}
	declaration := declarationUploadPart{name: "declaration", body: metadata}
	withMetadata := func(fields map[string]any) declarationUploadPart {
		return declarationUploadPart{name: "declaration", body: declarationUploadMetadata(t, fields)}
	}
	for _, test := range []struct {
		name   string
		parts  []declarationUploadPart
		mutate func(*http.Request)
	}{
		{name: "file first", parts: []declarationUploadPart{file, declaration}},
		{name: "no file", parts: []declarationUploadPart{declaration}},
		{name: "extra part", parts: []declarationUploadPart{declaration, file, file}},
		{name: "declaration as file", parts: []declarationUploadPart{{name: "declaration", filename: "d.json", body: metadata}, file}},
		{name: "file without filename", parts: []declarationUploadPart{declaration, {name: "file", contentType: "application/zip", body: []byte("x")}}},
		{name: "file without media type", parts: []declarationUploadPart{declaration, {name: "file", filename: "x", body: []byte("x")}}},
		{name: "empty file", parts: []declarationUploadPart{declaration, {name: "file", filename: "x", contentType: "application/zip"}}},
		{name: "transfer encoding", parts: []declarationUploadPart{declaration, {name: "file", filename: "x", contentType: "application/zip", headers: map[string]string{"Content-Transfer-Encoding": "base64"}, body: []byte("eA==")}}},
		{name: "inline asset in metadata", parts: []declarationUploadPart{withMetadata(map[string]any{"asset": map[string]any{"contentType": "text/plain", "contentBase64": "eA=="}}), file}},
		{name: "unknown member", parts: []declarationUploadPart{withMetadata(map[string]any{"unexpected": true}), file}},
		{name: "configuration class", parts: []declarationUploadPart{withMetadata(map[string]any{"class": "configuration", "type": "com.apple.configuration.passcode.settings"}), file}},
		{name: "inline asset type", parts: []declarationUploadPart{withMetadata(map[string]any{"type": "com.apple.asset.useridentity"}), file}},
		{name: "public data reference", parts: []declarationUploadPart{withMetadata(map[string]any{"payload": base64.StdEncoding.EncodeToString([]byte(`{"Authentication":{"Type":"None"},"Reference":{"DataURL":"https://static.example.test/a.txt","ContentType":"text/plain","Size":1,"Hash-SHA-256":"ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"}}`))}), file}},
		{name: "create without target", parts: []declarationUploadPart{withMetadata(map[string]any{"enrolmentIds": []string{}}), file}},
		{name: "json content type", parts: []declarationUploadPart{declaration, file}, mutate: func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }},
		{name: "missing idempotency key", parts: []declarationUploadPart{declaration, file}, mutate: func(r *http.Request) { r.Header.Del("Idempotency-Key") }},
		{name: "query string", parts: []declarationUploadPart{declaration, file}, mutate: func(r *http.Request) { r.URL.RawQuery = "x=1" }},
		{name: "cross site", parts: []declarationUploadPart{declaration, file}, mutate: func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{name: "content encoding", parts: []declarationUploadPart{declaration, file}, mutate: func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			router, spy := declarationUploadRouter(t, declarationUploadSession)
			contentType, body := declarationUploadBody(t, test.parts)
			request := declarationUploadRequest(contentType, body)
			if test.mutate != nil {
				test.mutate(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || spy.save != 0 || !json.Valid(response.Body.Bytes()) {
				t.Fatalf("malformed upload = HTTP %d with %d saves (body %s), want one JSON 400 and no save", response.Code, spy.save, response.Body)
			}
		})
	}
}

func TestMDMDeclarationUploadBoundsTheWholeEnvelope(t *testing.T) {
	t.Parallel()
	// A tiny, valid file with a substantial epilogue exceeds the request
	// budget without exceeding either part limit. Do not allocate the padding.
	const paddingBytes = 80 << 20
	contentType, body := declarationUploadBody(t, []declarationUploadPart{
		{name: "declaration", body: declarationUploadMetadata(t, nil)},
		{name: "file", filename: "data.bin", contentType: "application/octet-stream", body: []byte("fixture bytes")},
	})
	for _, tc := range []struct {
		name   string
		length int64
	}{
		{"declared length", int64(len(body)) + paddingBytes},
		{"chunked", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router, spy := declarationUploadRouter(t, declarationUploadSession)
			request := declarationUploadRequest(contentType, body)
			request.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), io.LimitReader(uploadPadding{}, paddingBytes)))
			request.ContentLength = tc.length
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || spy.save != 0 {
				t.Fatalf("oversized envelope = HTTP %d with %d saves, want 400 with no save", response.Code, spy.save)
			}
		})
	}
}

type uploadPadding struct{}

func (uploadPadding) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestMDMDeclarationUploadAuthenticatesBeforeReadingTheFile(t *testing.T) {
	t.Parallel()
	router, spy := declarationUploadRouter(t, declarationRouteSessions{err: auth.ErrSessionUnavailable})
	contentType, body := declarationUploadBody(t, []declarationUploadPart{
		{name: "declaration", body: declarationUploadMetadata(t, nil)},
		{name: "file", filename: "data.bin", contentType: "application/octet-stream", body: []byte("fixture bytes")},
	})
	request := declarationUploadRequest(contentType, body)
	reader := request.Body.(*readCloser)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || spy.save != 0 {
		t.Fatalf("unauthenticated upload = HTTP %d with %d saves, want 401 and no save", response.Code, spy.save)
	}
	if reader.Len() != len(body) {
		t.Fatal("unauthenticated upload read the request body before refusing")
	}
}
