package mdmreadsuite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Adapt example 1 of watch.enrollment, credential.certificate and simple
// activation at Apple's 27.3 release pin (4247d8083a5d). The signed requests
// represent the phone side of Watch pairing; no Watch or profile is enrolled.
func TestMDMReleaseWatchEnrolmentMountedDelivery(t *testing.T) {
	t.Parallel()
	const (
		kind           = "com.apple.configuration.watch.enrollment"
		assetKind      = "com.apple.asset.credential.certificate"
		identifier     = "com.example.watch-enrolment"
		anchor         = identifier + ".anchor"
		activation     = identifier + ".activation"
		assetOrigin    = "https://assets.example.test"
		media          = "application/pem"
		firstPayload   = `{"EnrollmentProfileURL":"https://enrol.example.test` + enrol.WatchEnrollmentPath + `","AnchorCertificateAssetReferences":["` + anchor + `"]}`
		nextPayload    = `{"EnrollmentProfileURL":"https://enrol-next.example.test` + enrol.WatchEnrollmentPath + `","AnchorCertificateAssetReferences":["` + anchor + `"]}`
		activationBody = `{"StandardConfigurations":["` + identifier + `"]}`
		advertisement  = `{"StatusItems":{"management":{"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + kind + `"],"assets":["` + assetKind + `"]}}}}},"Errors":[]}`
	)
	f := newManagementFixture(t) // The device-channel enrolment is already supervised.
	pool := f.harness.ApplicationPool()
	now := time.Now()
	if err := mdmdb.New(pool).RecordMDMDeviceInformationTarget(t.Context(), mdmdb.RecordMDMDeviceInformationTargetParams{
		DeviceChannelID: f.channel.DeviceChannelID,
		Platform:        pgtype.Text{String: "ios", Valid: true},
		ModelFamily:     pgtype.Text{String: "iPhone", Valid: true},
		OperatingSystem: pgtype.Text{String: "iOS", Valid: true},
		OsVersion:       pgtype.Text{String: "27.3", Valid: true},
		ModelIdentifier: pgtype.Text{String: "iPhone16,2", Valid: true},
		UpdatedAt:       pgtype.Timestamptz{Time: now, Valid: true},
	}); err != nil {
		t.Fatal(err)
	}
	cipher := uploadFixtureAssetCipher(t, f)
	f.engine = declarative.NewPostgresEngine(pool, true, assetOrigin).WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(cipher)
	service := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), true, assetOrigin).
		WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(cipher)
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
	f.router = router
	phone := newSignedDDMFixtureDevice(t, f)

	status := func(report string) {
		t.Helper()
		if out := phone.send(t, phone.channel, "status", []byte(report)); out.Code != http.StatusOK || out.Body.Len() != 0 {
			t.Fatalf("signed iPhone status = HTTP %d with %d bytes, want empty 200", out.Code, out.Body.Len())
		}
	}
	manifest := func() declarative.Manifest {
		t.Helper()
		out := phone.checkIn(t, "declaration-items")
		var listed declarative.Manifest
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &listed) != nil || listed.DeclarationsToken == "" {
			t.Fatalf("signed iPhone declaration-items = HTTP %d, want a versioned manifest", out.Code)
		}
		return listed
	}
	fetch := func(items []declarative.Item, class, name, typ, payload string) string {
		t.Helper()
		out := phone.checkIn(t, "declaration/"+class+"/"+name)
		var served servedDeclaration
		var got, want map[string]any
		if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &served) != nil || served.Type != typ || served.Identifier != name ||
			served.ServerToken == "" || !slices.Contains(items, declarative.Item{Identifier: name, ServerToken: served.ServerToken}) ||
			json.Unmarshal(served.Payload, &got) != nil || json.Unmarshal([]byte(payload), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("signed iPhone fetch of %s = HTTP %d, want the manifest item and authored payload", name, out.Code)
		}
		return served.ServerToken
	}

	status(advertisement)
	before := manifest()
	// The save route requires a target on creation. Publish the anchor first,
	// then assign the configuration and its activation to the same iPhone.
	certificate := releaseWatchAnchor(t, now)
	body, err := json.Marshal(map[string]any{
		"class": "asset", "type": assetKind, "identifier": anchor, "payload": base64.StdEncoding.EncodeToString([]byte(`{}`)),
		"enrolmentIds": []string{f.identity.enrolment.String()},
		"asset":        map[string]string{"contentType": media, "contentBase64": base64.StdEncoding.EncodeToString(certificate)},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := mountedSyncRequest(f.identity).WithContext(t.Context())
	request.URL.Path = "/api/v1/mdm/declarations"
	request.Body, request.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	request.Header.Set("Idempotency-Key", "release-watch-save-anchor")
	out := httptest.NewRecorder()
	f.router.ServeHTTP(out, request)
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &receipt) != nil || receipt.DeclarationID == "" {
		t.Fatalf("Owner save of Watch certificate asset = HTTP %d, want an assigned asset receipt", out.Code)
	}
	// Change only supervision. Advertising support and having the right
	// anchor assigned are not enough to author Watch enrolment on an iPhone.
	setSupervision := func(supervised bool) {
		t.Helper()
		if err := mdmdb.New(pool).RecordMDMDeviceInformationSupervision(t.Context(), mdmdb.RecordMDMDeviceInformationSupervisionParams{
			DeviceChannelID: f.channel.DeviceChannelID, Supervised: pgtype.Bool{Bool: supervised, Valid: true},
		}); err != nil {
			t.Fatal(err)
		}
	}
	setSupervision(false)
	unsupervised := manifest()
	if code, _ := f.save("", "configuration", kind, identifier, firstPayload, "watch-unsupervised"); code != http.StatusBadRequest {
		t.Fatalf("Watch enrolment save to an unsupervised iPhone = HTTP %d, want 400", code)
	}
	if _, found := f.read()[identifier]; found || !reflect.DeepEqual(manifest(), unsupervised) {
		t.Fatal("the refused Watch save persisted a declaration or changed the phone manifest")
	}
	setSupervision(true)
	id := f.mustSave("", "configuration", kind, identifier, firstPayload, "watch-save")
	f.mustSave("", "activation", activationType, activation, activationBody, "watch-activate")

	first := manifest()
	if first.DeclarationsToken == before.DeclarationsToken {
		t.Fatal("authoring and assigning the Watch chain did not change the phone manifest token")
	}
	firstToken := fetch(first.Declarations.Configurations, "configuration", identifier, kind, firstPayload)
	activationToken := fetch(first.Declarations.Activations, "activation", activation, activationType, activationBody)
	assetURL := assetOrigin + "/mdm/v1/assets/" + receipt.DeclarationID
	fetch(first.Declarations.Assets, "asset", anchor, assetKind, `{"Reference":{"DataURL":"`+assetURL+`","ContentType":"`+media+`"},"Authentication":{"Type":"MDM"}}`)
	files := assetdelivery.NewHandler(assetdelivery.NewPostgresRepository(f.harness.AssetPool()).WithHostedAssetCipher(cipher))
	fileRequest := httptest.NewRequestWithContext(t.Context(), http.MethodGet, assetURL, nil)
	denied := httptest.NewRecorder()
	files.ServeHTTP(denied, fileRequest)
	if denied.Code != http.StatusBadRequest || denied.Body.Len() != 0 {
		t.Fatalf("anonymous Watch anchor fetch = HTTP %d, want empty 400", denied.Code)
	}
	fileRequest.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(phone.der))
	file := httptest.NewRecorder()
	files.ServeHTTP(file, fileRequest)
	if file.Code != http.StatusOK || file.Header().Get("Content-Type") != media || !bytes.Equal(file.Body.Bytes(), certificate) {
		t.Fatalf("assigned iPhone anchor fetch = HTTP %d, want exact uploaded PEM and its media type", file.Code)
	}

	assignment := func() (string, httpapi.MDMDeclarationReadAssignment) {
		t.Helper()
		item := f.read()[identifier]
		if item.ID != id || item.RevisionID == nil || *item.RevisionID == "" || len(item.Assignments) != 1 {
			t.Fatalf("Owner read did not identify Watch enrolment and its sole assignment: %+v", item)
		}
		row := item.Assignments[0]
		if row.EnrolmentID != f.identity.enrolment.String() || row.Channel != "device" || row.Ownership != "direct" ||
			row.SentRevisionID == nil || *row.SentRevisionID != *item.RevisionID || row.SentAt == nil {
			t.Fatalf("Owner read did not show the exact Watch revision served to the assigned iPhone: %+v", row)
		}
		return *item.RevisionID, row
	}
	firstRevision, row := assignment()
	if row.Reported != nil {
		t.Fatal("fetching the Watch configuration alone appeared as device-reported status")
	}
	if revisedID := f.mustSave(id, "configuration", kind, identifier, nextPayload, "watch-revise"); revisedID != id {
		t.Fatal("editing the Watch configuration created a different declaration")
	}
	next := manifest()
	nextToken := fetch(next.Declarations.Configurations, "configuration", identifier, kind, nextPayload)
	if nextToken == firstToken || next.DeclarationsToken == first.DeclarationsToken || !slices.Equal(next.Declarations.Assets, first.Declarations.Assets) ||
		!slices.Contains(next.Declarations.Activations, declarative.Item{Identifier: activation, ServerToken: activationToken}) {
		t.Fatal("editing the Watch URL did not revise the configuration and manifest while retaining the anchor and activation")
	}
	nextRevision, row := assignment()
	if nextRevision == firstRevision || row.Reported != nil {
		t.Fatal("the revised Watch declaration was not distinct from the earlier revision and device-reported state")
	}
	for _, report := range []struct{ token, state, revision string }{
		{firstToken, "stale-token", firstRevision},
		{nextToken, "matched", nextRevision},
	} {
		status(`{"StatusItems":{"management":{"declarations":{"activations":[],"configurations":[{"identifier":"` + identifier + `","server-token":"` + report.token + `","active":true,"valid":"valid"}],"assets":[],"management":[]}}},"Errors":[],"FullReport":false}`)
		revision, row := assignment()
		got := row.Reported
		if revision != nextRevision || got == nil || got.State != report.state || got.RevisionID == nil || *got.RevisionID != report.revision ||
			got.Active == nil || !*got.Active || got.Valid == nil || *got.Valid != "valid" || got.ObservedAt == nil {
			t.Fatalf("Owner read did not distinguish a %s Watch report from the currently served revision: %+v", report.state, got)
		}
	}
}

// The hosted anchor is a stand-in CA. Only its public certificate is uploaded.
func releaseWatchAnchor(t *testing.T, now time.Time) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic Watch enrolment anchor"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
