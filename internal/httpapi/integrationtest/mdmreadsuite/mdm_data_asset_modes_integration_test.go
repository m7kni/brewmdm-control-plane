package mdmreadsuite

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

func TestMountedDDMDataAssetDeliveryModes(t *testing.T) {
	t.Parallel()
	const kind = "com.apple.asset.data"
	const privateOrigin = "https://assets.example.test"
	const publicURL = "https://static.example.test/fixtures/data-v1.txt"
	const mimeType = "text/plain"
	f := newManagementFixture(t)
	f.status(`{"StatusItems":{"management":{"client-capabilities":{"supported-payloads":{"declarations":{"assets":["com.apple.asset.data"]}}}}},"Errors":[]}`)
	pool := f.harness.ApplicationPool()
	service := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), true, privateOrigin).WithStatusSubscriptionsEnabled(true)
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeclarationRoutes(router, httpapi.MDMDeclarationRoutesConfig{
		Sessions: auth.NewStore(pool), Authority: service, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountMDMDeclarationsReadRoutes(router, httpapi.MDMDeclarationsReadRoutesConfig{
		Pool: pool, ExpectedOrigin: ownerEnrollmentTestOrigin, MaximumItems: 100,
	}); err != nil {
		t.Fatal(err)
	}
	body := []byte("inert asset fixture\n")
	digest := sha256.Sum256(body)
	hash := hex.EncodeToString(digest[:])
	publicPayload := func(url, sha string) string {
		data, err := json.Marshal(map[string]any{
			"Authentication": map[string]any{"Type": "None"},
			"Reference":      map[string]any{"DataURL": url, "ContentType": mimeType, "Size": len(body), "Hash-SHA-256": sha},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	saveRequest := func(t *testing.T, id, identifier, assetType, payload string, asset *declarative.AssetInput) []byte {
		t.Helper()
		input := map[string]any{"class": "asset", "type": assetType, "identifier": identifier, "payload": base64.StdEncoding.EncodeToString([]byte(payload)), "enrolmentIds": []string{f.identity.enrolment.String()}}
		if id != "" {
			input["declarationId"], input["enrolmentIds"] = id, []string{}
		}
		if asset != nil {
			input["asset"] = map[string]any{"contentType": asset.ContentType, "contentBase64": base64.StdEncoding.EncodeToString(asset.Content)}
		}
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	mountedSave := func(data []byte, nonce string) (int, string) {
		request := mountedSyncRequest(f.identity)
		request.URL.Path = "/api/v1/mdm/declarations"
		request.Body, request.ContentLength = io.NopCloser(bytes.NewReader(data)), int64(len(data))
		request.Header.Set("Idempotency-Key", "fixture-asset-mode-"+nonce)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var receipt struct{ DeclarationID string }
		_ = json.Unmarshal(response.Body.Bytes(), &receipt)
		return response.Code, receipt.DeclarationID
	}
	save := func(t *testing.T, id, identifier, assetType, payload, nonce string, upload bool) (int, string) {
		t.Helper()
		var asset *declarative.AssetInput
		if upload {
			asset = &declarative.AssetInput{ContentType: mimeType, Content: body}
		}
		return mountedSave(saveRequest(t, id, identifier, assetType, payload, asset), nonce)
	}

	// This is the first new assertion on the red ref. The unchanged mounted
	// Save rejects it as an asset create without uploaded bytes.
	status, publicID := save(t, "", "com.example.public-data", kind, publicPayload(publicURL, hash), "external", false)
	if status != http.StatusOK || publicID == "" {
		t.Fatalf("explicit public data save = HTTP %d, want 200", status)
	}
	edit := mountedSyncRequest(f.identity)
	edit.Method, edit.URL.Path = http.MethodGet, "/api/v1/mdm/declarations/"+publicID+"/document"
	edit.Body, edit.ContentLength = http.NoBody, 0
	edit.Header.Del("Idempotency-Key")
	edit.Header.Del("Content-Type")
	editResponse := httptest.NewRecorder()
	router.ServeHTTP(editResponse, edit)
	var doc declarative.ProductivityDocument
	var publicEdit map[string]any
	if editResponse.Code != http.StatusOK || editResponse.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(editResponse.Body.Bytes(), &doc) != nil || doc.DeclarationID != publicID || json.Unmarshal(doc.Payload, &publicEdit) != nil {
		t.Fatalf("explicit public asset could not reopen (HTTP %d)", editResponse.Code)
	}
	if canonical, err := json.Marshal(publicEdit); err != nil || string(canonical) != publicPayload(publicURL, hash) {
		t.Fatal("asset editor changed the already-public None reference")
	}
	status, privateID := save(t, "", "com.example.private-data", kind, `{}`, "private", true)
	if status != http.StatusOK || privateID == "" {
		t.Fatalf("private data save = HTTP %d, want 200", status)
	}

	// The installed certificate fixture belongs to the same enrolment as the
	// authenticated Save. No Apple service, live device or network is used.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "constructed asset mode signer"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certHash, challenge := sha256.Sum256(der), sha256.Sum256([]byte(uuid.NewString()))
	for _, entry := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, []any{challenge[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, []any{challenge[:]}},
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,$3,$4)`, []any{certHash[:], der, cert.NotAfter, f.channel.DeviceChannelID}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, []any{certHash[:], challenge[:]}},
		{`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, []any{f.channel.DeviceChannelID, certHash[:]}},
	} {
		if _, err := pool.Exec(t.Context(), entry.sql, entry.args...); err != nil {
			t.Fatal(err)
		}
	}
	verifier, err := mdm.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	checkinService := checkin.NewPostgresService(pool, nil)
	checkinService.RequireIssuedIdentity()
	checkinService.WithDeclarativeEngine(f.engine)
	checkinHandler := checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkinService})
	checkIn := func(t *testing.T, channel, endpoint string, sign bool) *httptest.ResponseRecorder {
		t.Helper()
		data, err := plist.Marshal(map[string]any{"MessageType": "DeclarativeManagement", "UDID": channel, "Endpoint": endpoint})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPut, mdm.CheckInPath, bytes.NewReader(data))
		if sign {
			signed, err := pkcs7.NewSignedData(data)
			if err != nil {
				t.Fatal(err)
			}
			if err = signed.AddSigner(cert, key, pkcs7.SignerInfoConfig{}); err != nil {
				t.Fatal(err)
			}
			signed.Detach()
			encoded, err := signed.Finish()
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Mdm-Signature", base64.StdEncoding.EncodeToString(encoded))
		}
		out := httptest.NewRecorder()
		checkinHandler.ServeHTTP(out, request)
		return out
	}
	readbackAsset := func(t *testing.T, identifier, mode, url, contentType string, content []byte) string {
		t.Helper()
		digest := sha256.Sum256(content)
		out := checkIn(t, f.channel.DeviceChannelID, "declaration/asset/"+identifier, true)
		var reply struct {
			Type, Identifier, ServerToken string
			Payload                       struct {
				Authentication struct{ Type string }
				Reference      struct {
					DataURL, ContentType string
					Size                 int
					Hash                 string `json:"Hash-SHA-256"`
				}
			}
		}
		if out.Code != http.StatusOK || out.Header().Get("Content-Type") != "application/json" || json.Unmarshal(out.Body.Bytes(), &reply) != nil || reply.Type != kind || reply.Identifier != identifier || reply.ServerToken == "" ||
			reply.Payload.Authentication.Type != mode || reply.Payload.Reference.DataURL != url || reply.Payload.Reference.ContentType != contentType || reply.Payload.Reference.Size != len(content) || reply.Payload.Reference.Hash != hex.EncodeToString(digest[:]) {
			t.Fatalf("signed readback did not return the exact %s asset metadata (HTTP %d)", mode, out.Code)
		}
		return reply.ServerToken
	}
	readback := func(t *testing.T, identifier, mode, url string) string {
		t.Helper()
		return readbackAsset(t, identifier, mode, url, mimeType, body)
	}
	privatePath := "/mdm/v1/assets/" + privateID
	first := readback(t, "com.example.public-data", "None", publicURL)
	readback(t, "com.example.private-data", "MDM", privateOrigin+privatePath)

	listener := assetdelivery.NewHandler(assetdelivery.NewPostgresRepository(f.harness.AssetPool()))
	download := func(path string, certificate bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		if certificate {
			request.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(der))
		}
		response := httptest.NewRecorder()
		listener.ServeHTTP(response, request)
		return response
	}
	if got := download(privatePath, true); got.Code != http.StatusOK || got.Header().Get("Content-Type") != mimeType || got.Header().Get("Content-Length") != strconv.Itoa(len(body)) || !bytes.Equal(got.Body.Bytes(), body) {
		t.Fatalf("private listener did not return exact bytes and headers (HTTP %d)", got.Code)
	}
	t.Run("protected-archive", func(t *testing.T) {
		const identifier = "com.example.protected-archive"
		const contentType = "application/zip"
		archive := inertDDMAssetZIP(t)
		upload := &declarative.AssetInput{ContentType: contentType, Content: archive}
		wire := saveRequest(t, "", identifier, kind, `{}`, upload)
		// The mounted JSON ingress limit applies before the decoded asset limit.
		// Keep the ZIP and every JSON field identical; vary only trailing whitespace.
		remaining := int(browserauth.BrowserAuthOuterIngressBytes) - len(wire)
		if remaining < 0 {
			t.Fatal("archive fixture exceeds the mounted request budget before padding")
		}
		wire = append(wire, bytes.Repeat([]byte{' '}, remaining+1)...)
		if status, id := mountedSave(wire, "archive-over-limit"); status != http.StatusBadRequest || id != "" {
			t.Fatalf("protected archive above request limit: HTTP %d, want 400 without a declaration", status)
		}
		if out := checkIn(t, f.channel.DeviceChannelID, "declaration/asset/"+identifier, true); out.Code != http.StatusNotFound || out.Body.Len() != 0 {
			t.Fatalf("oversized archive was not withheld on signed readback: HTTP %d", out.Code)
		}
		status, id := mountedSave(wire[:len(wire)-1], "archive-at-limit")
		if status != http.StatusOK || id == "" {
			t.Fatalf("protected archive at request limit: HTTP %d, want 200 with a declaration", status)
		}
		path := "/mdm/v1/assets/" + id
		readbackAsset(t, identifier, "MDM", privateOrigin+path, contentType, archive)
		got := download(path, true)
		if got.Code != http.StatusOK || got.Header().Get("Content-Type") != contentType || got.Header().Get("Content-Length") != strconv.Itoa(len(archive)) || got.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("protected archive did not return the expected HTTP response and headers: HTTP %d", got.Code)
		}
		if !bytes.Equal(got.Body.Bytes(), archive) {
			t.Fatal("protected archive download differs from uploaded bytes")
		}
		if got := download(path, false); got.Code != http.StatusBadRequest || got.Body.Len() != 0 {
			t.Fatalf("protected archive anonymous fetch did not return empty HTTP 400: HTTP %d", got.Code)
		}
	})
	t.Run("replacement", func(t *testing.T) {
		const identifier = "com.example.private-data"
		before := readback(t, identifier, "MDM", privateOrigin+privatePath)
		replacement := []byte("replacement asset fixture, longer than the first\n")
		upload := &declarative.AssetInput{ContentType: mimeType, Content: replacement}
		if status, id := mountedSave(saveRequest(t, privateID, identifier, kind, `{}`, upload), "replacement"); status != http.StatusOK || id != privateID {
			t.Fatalf("mounted replacement kept identifier %q with HTTP %d, want %q with 200", id, status, privateID)
		}
		var revision string
		if err := pool.QueryRow(t.Context(), `SELECT current_revision_id::text FROM mdm_declarations WHERE id=$1`, privateID).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		path := "/mdm/v1/assets/" + revision
		after := readbackAsset(t, identifier, "MDM", privateOrigin+path, mimeType, replacement)
		list := checkIn(t, f.channel.DeviceChannelID, "declaration-items", true)
		if after == before || list.Code != http.StatusOK || !bytes.Contains(list.Body.Bytes(), []byte(after)) || bytes.Contains(list.Body.Bytes(), []byte(before)) {
			t.Fatal("replacement did not change the declaration token in the manifest")
		}
		if got := download(path, true); got.Code != http.StatusOK || got.Header().Get("Content-Type") != mimeType || got.Header().Get("Content-Length") != strconv.Itoa(len(replacement)) || !bytes.Equal(got.Body.Bytes(), replacement) {
			t.Fatalf("replacement download did not return exact bytes and headers (HTTP %d)", got.Code)
		}
		// A device that read the earlier Reference still gets the bytes it will hash.
		if got := download(privatePath, true); got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), body) {
			t.Fatalf("stale fetch did not return the earlier revision's bytes (HTTP %d)", got.Code)
		}
		if got := download(path, false); got.Code != http.StatusBadRequest || got.Body.Len() != 0 {
			t.Fatalf("anonymous replacement fetch: HTTP %d, want empty 400", got.Code)
		}
		if status, _ := save(t, publicID, "com.example.public-data", kind, publicPayload(publicURL, hash), "replace-public", true); status != http.StatusBadRequest {
			t.Fatalf("file upload onto an external reference = HTTP %d, want 400", status)
		}
	})
	for _, out := range []*httptest.ResponseRecorder{
		download(privatePath, false), download("/mdm/v1/assets/"+publicID, true),
		checkIn(t, f.channel.DeviceChannelID, "declaration/asset/com.example.public-data", false),
		checkIn(t, "fixture-foreign-channel", "declaration/asset/com.example.public-data", true),
	} {
		if out.Code != http.StatusBadRequest || out.Body.Len() != 0 {
			t.Fatalf("expected empty identity or locator refusal, got HTTP %d", out.Code)
		}
	}

	for _, test := range []struct {
		name, id, identifier, assetType, payload string
		upload                                   bool
	}{
		{"query", "", "com.example.refused", kind, publicPayload(publicURL+"?proof=fixture", hash), false},
		{"fragment", "", "com.example.refused", kind, publicPayload(publicURL+"#fixture", hash), false},
		{"http", "", "com.example.refused", kind, publicPayload("http"+strings.TrimPrefix(publicURL, "https"), hash), false},
		{"private-origin", "", "com.example.refused", kind, publicPayload(privateOrigin+privatePath, hash), false},
		{"private-origin-alias", "", "com.example.refused", kind, publicPayload("https://Assets.Example.Test.:8443"+privatePath, hash), false},
		{"user-info", "", "com.example.refused", kind, publicPayload("https://fixture@static.example.test/data.txt", hash), false},
		{"bad-digest", "", "com.example.refused", kind, publicPayload(publicURL, "invalid"), false},
		{"wrong-case-size", "", "com.example.refused", kind, strings.Replace(publicPayload(publicURL, hash), `"Size":`, `"size":`, 1), false},
		{"credential", "", "com.example.refused", "com.apple.asset.credential.userpassword", publicPayload(publicURL, hash), false},
		{"mixed", "", "com.example.refused", kind, publicPayload(publicURL, hash), true},
		{"downgrade", privateID, "com.example.private-data", kind, publicPayload(publicURL, hash), false},
		{"omitted-mode", publicID, "com.example.public-data", kind, `{}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got, _ := save(t, test.id, test.identifier, test.assetType, test.payload, test.name, test.upload); got != http.StatusBadRequest {
				t.Fatalf("unsafe asset save = HTTP %d, want 400", got)
			}
		})
	}
	updatedURL := strings.Replace(publicURL, "-v1", "-v2", 1)
	if status, id := save(t, publicID, "com.example.public-data", kind, publicPayload(updatedURL, hash), "external-revision", false); status != http.StatusOK || id != publicID {
		t.Fatalf("public asset revision did not keep its identifier (HTTP %d)", status)
	}
	second := readback(t, "com.example.public-data", "None", updatedURL)
	list := checkIn(t, f.channel.DeviceChannelID, "declaration-items", true)
	if second == first || list.Code != http.StatusOK || !bytes.Contains(list.Body.Bytes(), []byte(second)) || bytes.Contains(list.Body.Bytes(), []byte(first)) {
		t.Fatal("public asset revision did not replace the token in the declaration list")
	}
	f.status(`{"StatusItems":{"management":{"client-capabilities":{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.passcode.settings"]}}}}},"Errors":[]}`)
	if out := checkIn(t, f.channel.DeviceChannelID, "declaration/asset/com.example.public-data", true); out.Code != http.StatusNotFound || out.Body.Len() != 0 {
		t.Fatalf("asset absent from current capabilities still read back: HTTP %d", out.Code)
	}
}

// inertDDMAssetZIP makes a data-only archive with regular, non-executable
// members. Store the long text member uncompressed to exercise transfer size.
func inertDDMAssetZIP(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for _, member := range []struct{ name, text string }{
		{"fixture/readme.txt", "Synthetic DDM delivery fixture. Contains only text data.\n"},
		{"fixture/data/labels.csv", "label,value\n" + strings.Repeat("synthetic fixture,ordinary data\n", 1200)},
	} {
		header := &zip.FileHeader{Name: member.name, Method: zip.Store, Modified: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)}
		header.SetMode(0644)
		file, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(file, member.text); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
