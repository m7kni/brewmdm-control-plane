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
	"io/fs"
	"math/big"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strconv"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// TestMountedDDMAssetBinaryUpload drives upload, edit and replacement through
// the mounted Owner routes, then exercises the signed manifest, referencing
// configuration and certificate-bound listener for a macOS background-task
// archive and a credential rotation.
func TestMountedDDMAssetBinaryUpload(t *testing.T) {
	t.Parallel()
	const (
		dataType       = "com.apple.asset.data"
		credentialType = "com.apple.asset.credential.userpassword" // #nosec G101 -- a declaration type name, not a credential.
		privateOrigin  = "https://assets.example.test"
		archiveType    = "application/zip"
	)
	f := newManagementFixture(t)
	f.status(`{"StatusItems":{"management":{"client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.data","com.apple.asset.credential.userpassword"],"configurations":["com.apple.configuration.services.background-tasks"]}}}}},"Errors":[]}`)
	pool := f.harness.ApplicationPool()
	cipher := uploadFixtureAssetCipher(t, f)
	service := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), true, privateOrigin).WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(cipher)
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
	type receipt struct {
		status int
		id     string
		body   []byte
	}
	finish := func(request *http.Request, nonce string) receipt {
		request.Header.Set("Idempotency-Key", "fixture-asset-upload-"+nonce)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var decoded struct{ DeclarationID string }
		_ = json.Unmarshal(response.Body.Bytes(), &decoded)
		return receipt{response.Code, decoded.DeclarationID, response.Body.Bytes()}
	}
	metadata := func(t *testing.T, id, identifier, kind string) []byte {
		t.Helper()
		input := map[string]any{"class": "asset", "type": kind, "identifier": identifier, "payload": base64.StdEncoding.EncodeToString([]byte("{}")), "enrolmentIds": []string{f.identity.enrolment.String()}}
		if id != "" {
			input["declarationId"], input["enrolmentIds"] = id, []string{}
		}
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	upload := func(t *testing.T, id, identifier, kind, filename, contentType string, content []byte, nonce string) receipt {
		t.Helper()
		var buffer bytes.Buffer
		writer := multipart.NewWriter(&buffer)
		part, err := writer.CreateFormField("declaration")
		if err == nil {
			_, err = part.Write(metadata(t, id, identifier, kind))
		}
		if err == nil {
			header := textproto.MIMEHeader{}
			header.Set("Content-Disposition", `form-data; name="file"; filename="`+filename+`"`)
			header.Set("Content-Type", contentType)
			part, err = writer.CreatePart(header)
		}
		if err == nil {
			_, err = part.Write(content)
		}
		if err == nil {
			err = writer.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		request := mountedSyncRequest(f.identity)
		request.URL.Path = "/api/v1/mdm/declarations/upload"
		request.Header.Set("Content-Type", writer.FormDataContentType())
		request.Body, request.ContentLength = io.NopCloser(bytes.NewReader(buffer.Bytes())), int64(buffer.Len())
		return finish(request, nonce)
	}
	jsonSave := func(t *testing.T, identifier, kind, contentType string, content []byte, nonce string) receipt {
		t.Helper()
		var input map[string]any
		if err := json.Unmarshal(metadata(t, "", identifier, kind), &input); err != nil {
			t.Fatal(err)
		}
		input["asset"] = map[string]any{"contentType": contentType, "contentBase64": base64.StdEncoding.EncodeToString(content)}
		data, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		request := mountedSyncRequest(f.identity)
		request.URL.Path = "/api/v1/mdm/declarations"
		request.Body, request.ContentLength = io.NopCloser(bytes.NewReader(data)), int64(len(data))
		return finish(request, nonce)
	}
	currentRevision := func(t *testing.T, id string) string {
		t.Helper()
		var revision string
		if err := pool.QueryRow(t.Context(), `SELECT current_revision_id::text FROM mdm_declarations WHERE id=$1`, id).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		return revision
	}

	readEdit := func(t *testing.T, id, expectedMedia string) declarative.ProductivityDocument {
		t.Helper()
		request := mountedSyncRequest(f.identity)
		request.Method, request.URL.Path = http.MethodGet, "/api/v1/mdm/declarations/"+id+"/document"
		request.Body, request.ContentLength = http.NoBody, 0
		request.Header.Del("Idempotency-Key")
		request.Header.Del("Content-Type")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var doc declarative.ProductivityDocument
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &doc) != nil || doc.DeclarationID != id {
			t.Fatalf("asset edit read = HTTP %d, want a non-cacheable selected asset document", response.Code)
		}
		var projection map[string]map[string]string
		if json.Unmarshal(doc.Payload, &projection) != nil || len(projection) != 2 || len(projection["Reference"]) != 1 || projection["Reference"]["ContentType"] != expectedMedia || len(projection["Authentication"]) != 1 || projection["Authentication"]["Type"] != "MDM" {
			t.Fatal("asset edit read must return only the media type and MDM mode, not the locator, digest or bytes")
		}
		return doc
	}

	device := newSignedDDMFixtureDevice(t, f)
	listener := assetdelivery.NewHandler(assetdelivery.NewPostgresRepository(f.harness.AssetPool()).WithHostedAssetCipher(cipher))
	download := func(path string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(device.der))
		response := httptest.NewRecorder()
		listener.ServeHTTP(response, request)
		return response
	}
	type reference struct {
		token, url, contentType string
		size                    int
		hash                    string
		integrity               bool
		body                    []byte
	}
	readback := func(t *testing.T, identifier, kind string) reference {
		t.Helper()
		out := device.checkIn(t, "declaration/asset/"+identifier)
		var reply struct {
			Type, Identifier, ServerToken string
			Payload                       struct {
				Authentication struct{ Type string }
				Reference      map[string]json.RawMessage
			}
		}
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &reply) != nil || reply.Type != kind || reply.Identifier != identifier || reply.ServerToken == "" || reply.Payload.Authentication.Type != "MDM" {
			t.Fatalf("signed readback of %s = HTTP %d, want an MDM-authenticated asset", identifier, out.Code)
		}
		got := reference{token: reply.ServerToken, body: out.Body.Bytes()}
		_ = json.Unmarshal(reply.Payload.Reference["DataURL"], &got.url)
		_ = json.Unmarshal(reply.Payload.Reference["ContentType"], &got.contentType)
		if raw, ok := reply.Payload.Reference["Size"]; ok {
			got.integrity = true
			_ = json.Unmarshal(raw, &got.size)
			_ = json.Unmarshal(reply.Payload.Reference["Hash-SHA-256"], &got.hash)
		} else if _, ok := reply.Payload.Reference["Hash-SHA-256"]; ok {
			t.Fatal("credential Reference carries a digest without a size")
		}
		return got
	}
	assertFile := func(t *testing.T, ref reference, path, contentType string, content []byte) {
		t.Helper()
		digest := sha256.Sum256(content)
		if ref.url != privateOrigin+path || ref.contentType != contentType || !ref.integrity || ref.size != len(content) || ref.hash != hex.EncodeToString(digest[:]) {
			t.Fatalf("signed Reference = %s %s size %d, want the exact locator, media type, size and digest of the upload", ref.url, ref.contentType, ref.size)
		}
		got := download(path)
		if got.Code != http.StatusOK || got.Header().Get("Content-Type") != contentType || got.Header().Get("Content-Length") != strconv.Itoa(len(content)) || got.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("listener download of %s = HTTP %d, want 200 with exact headers", path, got.Code)
		}
		if !bytes.Equal(got.Body.Bytes(), content) {
			t.Fatalf("listener download of %s differs from the uploaded bytes", path)
		}
	}

	t.Run("background-task archive", func(t *testing.T) {
		const (
			identifier = "com.example.task-archive"
			configID   = "com.example.task-configuration"
			activation = "com.example.task-activation"
		)
		first := uploadFixtureTaskArchive(t, 6<<20)
		saved := upload(t, "", identifier, dataType, "service.zip", archiveType, first, "archive-create")
		if saved.status != http.StatusOK || saved.id == "" {
			t.Fatalf("binary upload = HTTP %d, want 200 with a declaration", saved.status)
		}
		f.mustSave("", "configuration", "com.apple.configuration.services.background-tasks", configID, `{"TaskType":"com.example.fixture-task","ExecutableAssetReference":"`+identifier+`"}`, "task-config")
		f.mustSave("", "activation", "com.apple.activation.simple", activation, `{"StandardConfigurations":["`+configID+`"]}`, "task-activate")
		readManifest := func() declarative.Manifest {
			t.Helper()
			out := device.checkIn(t, "declaration-items")
			var manifest declarative.Manifest
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &manifest) != nil || manifest.DeclarationsToken == "" {
				t.Fatalf("signed declaration-items = HTTP %d, want a manifest", out.Code)
			}
			return manifest
		}
		readConfiguration := func() servedDeclaration {
			t.Helper()
			out := device.checkIn(t, "declaration/configuration/"+configID)
			var config servedDeclaration
			var payload struct{ ExecutableAssetReference string }
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &config) != nil || config.Identifier != configID || config.ServerToken == "" || json.Unmarshal(config.Payload, &payload) != nil || payload.ExecutableAssetReference != identifier {
				t.Fatalf("signed task configuration = HTTP %d, want the stable asset reference", out.Code)
			}
			return config
		}
		manifestBefore := readManifest()
		configBefore := readConfiguration()
		path := "/mdm/v1/assets/" + saved.id
		before := readback(t, identifier, dataType)
		assertFile(t, before, path, archiveType, first)
		assertUploadFixtureArchiveModes(t, download(path).Body.Bytes())
		editBefore := readEdit(t, saved.id, archiveType)

		second := uploadFixtureTaskArchive(t, 5<<20)
		replaced := upload(t, saved.id, identifier, dataType, "service-v2.zip", archiveType, second, "archive-replace")
		if replaced.status != http.StatusOK || replaced.id != saved.id {
			t.Fatalf("binary replacement = HTTP %d for %q, want 200 keeping %q", replaced.status, replaced.id, saved.id)
		}
		revisionPath := "/mdm/v1/assets/" + currentRevision(t, saved.id)
		after := readback(t, identifier, dataType)
		assertFile(t, after, revisionPath, archiveType, second)
		assertUploadFixtureArchiveModes(t, download(revisionPath).Body.Bytes())
		manifestAfter := readManifest()
		configAfter := readConfiguration()
		tokens := func(items []declarative.Item, id string) string {
			for _, item := range items {
				if item.Identifier == id {
					return item.ServerToken
				}
			}
			return ""
		}
		if after.token == before.token || manifestBefore.DeclarationsToken == manifestAfter.DeclarationsToken ||
			tokens(manifestBefore.Declarations.Assets, identifier) != before.token || tokens(manifestAfter.Declarations.Assets, identifier) != after.token ||
			configAfter.ServerToken != configBefore.ServerToken || tokens(manifestAfter.Declarations.Configurations, configID) != configBefore.ServerToken ||
			tokens(manifestBefore.Declarations.Activations, activation) == "" || tokens(manifestAfter.Declarations.Activations, activation) != tokens(manifestBefore.Declarations.Activations, activation) {
			t.Fatal("the activation and configuration must still refer to the same asset identifier, now listed with its new token")
		}
		if editAfter := readEdit(t, saved.id, archiveType); editAfter.RevisionID == editBefore.RevisionID {
			t.Fatal("the editor did not reopen the new revision")
		}
		// A device that read the earlier Reference still gets the bytes it hashes.
		if got := download(path); got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), first) {
			t.Fatalf("stale archive fetch = HTTP %d, want the earlier revision's exact bytes", got.Code)
		}
	})

	t.Run("bounded property list", func(t *testing.T) {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		oversized := bytes.Repeat([]byte{' '}, int(limits.DeclarationAssetBytes)+1) // #nosec G115 -- the limits reader keeps it below MaxInt32.
		if got := upload(t, "", "com.example.bounded-plist", dataType, "settings.plist", "application/x-plist", oversized, "bounded-plist"); got.status != http.StatusBadRequest || got.id != "" {
			t.Fatalf("property list over the declarationAssetBytes limit = HTTP %d, want 400 without a declaration", got.status)
		}
		if out := device.checkIn(t, "declaration/asset/com.example.bounded-plist"); out.Code != http.StatusNotFound {
			t.Fatalf("refused property list was published: HTTP %d", out.Code)
		}
	})

	t.Run("credential rotation", func(t *testing.T) {
		const identifier = "com.example.rotated-credential"
		firstSecret, secondSecret := "fixture-rotation-secret-one", "fixture-rotation-secret-two"
		first := []byte(`{"UserName":"fixture-user","Password":"` + firstSecret + `"}`)
		second := []byte(`{"UserName":"fixture-user","Password":"` + secondSecret + `"}`)
		saved := jsonSave(t, identifier, credentialType, "application/json", first, "credential-create")
		if saved.status != http.StatusOK || saved.id == "" {
			t.Fatalf("credential save = HTTP %d, want 200", saved.status)
		}
		path := "/mdm/v1/assets/" + saved.id
		before := readback(t, identifier, credentialType)
		editBefore := readEdit(t, saved.id, "application/json")
		rotated := upload(t, saved.id, identifier, credentialType, "credential.json", "application/json", second, "credential-rotate")
		if rotated.status != http.StatusOK || rotated.id != saved.id {
			t.Fatalf("credential rotation upload = HTTP %d, want 200 keeping the declaration", rotated.status)
		}
		revisionPath := "/mdm/v1/assets/" + currentRevision(t, saved.id)
		after := readback(t, identifier, credentialType)
		for _, ref := range []reference{before, after} {
			if ref.integrity || ref.contentType != "application/json" {
				t.Fatal("credential Reference must name only its locator and media type")
			}
		}
		if before.url != privateOrigin+path || after.url != privateOrigin+revisionPath || after.token == before.token {
			t.Fatal("credential rotation did not move the device to a new locator and token")
		}
		if got := download(revisionPath); got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), second) {
			t.Fatalf("rotated credential download = HTTP %d, want the new credential", got.Code)
		}
		if got := download(path); got.Code != http.StatusOK || !bytes.Equal(got.Body.Bytes(), first) {
			t.Fatalf("stale credential fetch = HTTP %d, want the earlier revision's credential", got.Code)
		}
		editAfter := readEdit(t, saved.id, "application/json")
		if editAfter.RevisionID == editBefore.RevisionID {
			t.Fatal("the credential editor did not reopen the new revision")
		}
		for _, body := range [][]byte{saved.body, rotated.body, before.body, after.body, editBefore.Payload, editAfter.Payload} {
			if bytes.Contains(body, []byte(firstSecret)) || bytes.Contains(body, []byte(secondSecret)) {
				t.Fatal("a save receipt or signed declaration exposed a credential value")
			}
		}
		var stored int
		if err := f.harness.AdminPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_declaration_asset_revisions WHERE declaration_id=$1 AND content_key_version IS NOT NULL AND position($2::bytea IN content)=0`, saved.id, []byte(secondSecret)).Scan(&stored); err != nil || stored != 1 {
			t.Fatalf("rotated credential is not sealed at rest (rows %d, error %v)", stored, err)
		}
	})
}

type signedDDMFixtureDevice struct {
	der     []byte
	channel mdm.EnrolmentChannel
	send    func(t *testing.T, channel mdm.EnrolmentChannel, endpoint string, report []byte) *httptest.ResponseRecorder
	request func(t *testing.T, message map[string]any) *httptest.ResponseRecorder
}

func (device signedDDMFixtureDevice) checkIn(t *testing.T, endpoint string) *httptest.ResponseRecorder {
	t.Helper()
	return device.send(t, device.channel, endpoint, nil)
}

// newSignedDDMFixtureDevice installs a synthetic issued identity for the
// fixture device and mounts the real check-in handler without a listener.
func newSignedDDMFixtureDevice(t *testing.T, f *managementFixture) signedDDMFixtureDevice {
	t.Helper()
	return newSignedDDMFixtureSigner(t, f, nil)
}

// A successor starts unbound in the same issued profile lineage. Only signed
// Authenticate can bind it to the existing channel.
func newSignedDDMFixtureSigner(t *testing.T, f *managementFixture, predecessorDER []byte) signedDDMFixtureDevice {
	t.Helper()
	ctx := t.Context()
	pool := f.harness.ApplicationPool()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "constructed DDM check-in signer"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certHash := sha256.Sum256(der)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	var challenge []byte
	var boundChannel *string
	if predecessorDER == nil {
		seed := sha256.Sum256([]byte(uuid.NewString()))
		challenge = seed[:]
		boundChannel = &f.channel.DeviceChannelID
		exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, challenge)
		exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, challenge)
	} else {
		predecessor := sha256.Sum256(predecessorDER)
		if err := pool.QueryRow(ctx, `SELECT challenge_sha256 FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, predecessor[:]).Scan(&challenge); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,$3,$4)`, certHash[:], der, cert.NotAfter, boundChannel)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, certHash[:], challenge)
	if boundChannel != nil {
		exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, *boundChannel, certHash[:])
	}
	verifier, err := mdm.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	checkinService := checkin.NewPostgresService(pool, nil)
	checkinService.RequireIssuedIdentity()
	checkinService.WithDeclarativeEngine(f.engine)
	router := chi.NewRouter()
	if err := httpapi.MountMDMRoutes(router, httpapi.MDMRoutesConfig{
		CheckIn: checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: checkinService}),
		Connect: http.NotFoundHandler(), SCEP: http.NotFoundHandler(),
	}); err != nil {
		t.Fatal(err)
	}
	request := func(t *testing.T, message map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		data, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := pkcs7.NewSignedData(data)
		if err == nil {
			err = signed.AddSigner(cert, key, pkcs7.SignerInfoConfig{})
		}
		var encoded []byte
		if err == nil {
			signed.Detach()
			encoded, err = signed.Finish()
		}
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPut, mdm.CheckInPath, bytes.NewReader(data))
		request.Header.Set("Mdm-Signature", base64.StdEncoding.EncodeToString(encoded))
		out := httptest.NewRecorder()
		router.ServeHTTP(out, request)
		return out
	}
	return signedDDMFixtureDevice{der: der, channel: f.channel, request: request, send: func(t *testing.T, channel mdm.EnrolmentChannel, endpoint string, report []byte) *httptest.ResponseRecorder {
		t.Helper()
		message := map[string]any{"MessageType": "DeclarativeManagement", "UDID": channel.DeviceChannelID, "Endpoint": endpoint}
		if channel.UserChannelID != "" {
			message["UserID"] = channel.UserChannelID
		}
		if report != nil {
			message["Data"] = report
		}
		return request(t, message)
	}}
}

// uploadFixtureAssetCipher seals credential files under a constant test key
// bound to this database's installation identity.
func uploadFixtureAssetCipher(t *testing.T, f *managementFixture) *brewcrypto.HostedAssetCipher {
	t.Helper()
	var instanceID string
	if err := f.harness.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil {
		t.Fatal(err)
	}
	instance, err := brewcrypto.ParseInstanceIdentity(instanceID)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x5a}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	return brewcrypto.NewHostedAssetCipher(keys, instance)
}

// uploadFixtureTaskArchive follows Apple's background-task archive contract:
// executable and supporting files, but no launchd configuration. Nothing is
// run. The opaque payload takes the archive beyond the JSON route's limit.
func uploadFixtureTaskArchive(t *testing.T, payloadBytes int) []byte {
	t.Helper()
	payload := make([]byte, payloadBytes)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for _, member := range []struct {
		name string
		mode fs.FileMode
		data []byte
	}{
		{"settings.json", 0o644, []byte(`{"mode":"fixture"}`)},
		{"bin/fixture-task", 0o755, []byte("#!/bin/sh\n# Synthetic fixture: never executed.\nexit 0\n")},
		{"data/payload.bin", 0o600, payload},
	} {
		header := &zip.FileHeader{Name: member.name, Method: zip.Store, Modified: time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)}
		header.SetMode(member.mode)
		file, err := writer.CreateHeader(header)
		if err == nil {
			_, err = file.Write(member.data)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// assertUploadFixtureArchiveModes reads the downloaded archive and checks each
// member kept its Unix permissions.
func assertUploadFixtureArchiveModes(t *testing.T, archive []byte) {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal("downloaded archive is not a readable ZIP")
	}
	want := map[string]fs.FileMode{
		"settings.json":    0o644,
		"bin/fixture-task": 0o755,
		"data/payload.bin": 0o600,
	}
	for _, file := range reader.File {
		mode, ok := want[file.Name]
		if !ok || file.Mode().Perm() != mode {
			t.Fatalf("downloaded member %s has mode %v, want %v", file.Name, file.Mode().Perm(), mode)
		}
		delete(want, file.Name)
	}
	if len(want) != 0 {
		t.Fatal("downloaded archive lost a member")
	}
}
