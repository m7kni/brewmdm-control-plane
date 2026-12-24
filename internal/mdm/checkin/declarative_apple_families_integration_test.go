package checkin

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
)

// The fixtures start with issued identities, not Apple pairing, ADE, SCEP or
// account-driven discovery. Every Authenticate, TokenUpdate and DDM request
// after that goes through the signed device endpoint. The asset bytes travel
// separately through the production listener with its restricted database role.
func TestSignedAppleFamilyDDMChannels(t *testing.T) {
	t.Parallel()
	const (
		pairingHost = "enrol.example.test"
		assetOrigin = "https://assets.example.test"
		assetType   = "com.apple.asset.credential.certificate"
		certConfig  = "com.apple.configuration.security.certificate"
		watchConfig = "com.apple.configuration.watch.enrollment"
		assetID     = "com.example.anchor"
		configID    = "com.example.configuration"
	)
	graph := newOwnedCheckinGraph(t)
	mux := http.NewServeMux()
	mux.Handle(mdmboundary.CheckInPath, graph.server.Config.Handler)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	f := graph.f
	q := mdmdb.New(f.pool)
	wrapping := sha256.Sum256([]byte("synthetic Apple family asset fixture"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := assetdelivery.LoadHostedAssetCipher(f.ctx, f.h.AssetPool(), keys)
	if err != nil {
		t.Fatal(err)
	}
	listener := assetdelivery.NewHandler(assetdelivery.NewPostgresRepository(f.h.AssetPool()).WithHostedAssetCipher(cipher))
	engine := declarative.NewPostgresEngine(f.pool, false, assetOrigin).WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(cipher)
	graph.service.WithDeclarativeEngine(engine)
	anchor, profileServer := fixturePairingServerChain(t, pairingHost)

	var phoneTransport *protocol.Transport
	var phoneCert *x509.Certificate
	for i, tc := range []struct {
		product, version, os, platform, family, config, setup, identity string
	}{
		{"iPhone16,2", "17.0", "iOS", "ios", "iPhone", watchConfig, "supervised", "UDID"},
		{"AppleTV14,1", "18.4", "tvOS", "tvos", "Apple TV", certConfig, "supervised", "UDID"},
		{"Watch7,1", "27.0", "watchOS", "watchos", "Apple Watch", certConfig, "supervised", "UDID"},
		{"RealityDevice14,1", "27.0", "visionOS", "visionos", "Apple Vision", certConfig, "device", "UDID"},
		{"RealityDevice14,1", "27.0", "visionOS", "visionos", "Apple Vision", certConfig, "user", "EnrollmentID"},
	} {
		t.Run(tc.os+"-"+tc.setup, func(t *testing.T) {
			channel := "family-" + uuid.NewString()
			var transport *protocol.Transport
			var cert *x509.Certificate
			switch tc.identity {
			case "EnrollmentID":
				transport, cert = issuedLineageSignerWithRightsKind(t, f.h, server, nil, "fixed-user-enrollment", 0)
			default:
				transport, cert = issuedSignerTransport(t, f.h, server)
			}
			requireSignedStatus(f.ctx, t, transport, map[string]any{"MessageType": "Authenticate", "Topic": "com.apple.mgmt.family", tc.identity: channel, "ProductName": tc.product, "OSVersion": tc.version}, http.StatusOK)
			token := raceToken(t, channel, "family")
			if tc.identity == "EnrollmentID" {
				token.Enrollment = mdm.Enrollment{EnrollmentID: channel}
			}
			requireSignedStatus(f.ctx, t, transport, token, http.StatusOK)
			var id uuid.UUID
			if err := f.pool.QueryRow(f.ctx, `SELECT id FROM mdm_enrolments WHERE normalised_id=$1`, channel).Scan(&id); err != nil {
				t.Fatal(err)
			}
			// Authenticate doesn't report supervision. Seed just that part of the
			// DeviceInformation response in this fixture; it is not an ADE witness.
			if tc.identity == "UDID" {
				if err := q.RecordMDMDeviceInformationSupervision(f.ctx, mdmdb.RecordMDMDeviceInformationSupervisionParams{DeviceChannelID: channel, Supervised: pgtype.Bool{Valid: true, Bool: tc.setup == "supervised"}}); err != nil {
					t.Fatal(err)
				}
			}
			target, err := validationtarget.Read(f.ctx, q, id)
			if err != nil || target.OS != tc.os || target.Platform != tc.platform || target.ModelFamily != tc.family || target.OSVersion != tc.version || target.Enrollment != tc.setup || target.Channel != "device" || target.Scope != "system" {
				t.Fatalf("validation target = %+v, %v", target, err)
			}
			if tc.os != "iOS" {
				// A valid device signer does not imply a second MDM user channel.
				// In particular, Vision User Enrollment uses EnrollmentID alone.
				userToken := *token
				if tc.identity == "EnrollmentID" {
					userToken.EnrollmentUserID = "fixture-enrolment-user"
				} else {
					userToken.UserID = "0A1B2C3D-0000-4000-8000-00000000F1C7"
					userToken.UserShortName = "fixture-user"
				}
				requireSignedStatus(f.ctx, t, transport, &userToken, http.StatusBadRequest)
				assertNoAppleFamilyUserChannel(t, graph, channel)
			}
			if err := engine.Enable(f.ctx, id, "fixture"); err != nil {
				t.Fatal(err)
			}
			request := func(endpoint string, data []byte) map[string]any {
				message := map[string]any{"MessageType": "DeclarativeManagement", tc.identity: channel, "Endpoint": endpoint}
				if data != nil {
					message["Data"] = data
				}
				return message
			}
			get := func(endpoint string, want int) []byte {
				t.Helper()
				reply := runSignedCheckin(f.ctx, transport, request(endpoint, nil))
				if reply.err != nil || reply.status != want {
					t.Fatalf("signed %s = HTTP %d, %v; want %d", endpoint, reply.status, reply.err, want)
				}
				return reply.body
			}
			manifest := func() declarative.Manifest {
				t.Helper()
				var m declarative.Manifest
				if err := json.Unmarshal(get("declaration-items", http.StatusOK), &m); err != nil {
					t.Fatal(err)
				}
				return m
			}
			report := fmt.Sprintf(`{"StatusItems":{"device.model.family":%q,"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"assets":[%q],"configurations":[%q,"com.apple.configuration.management.status-subscriptions"]},"status-items":["device.model.family"]}}},"Errors":[]}`, tc.family, assetType, tc.config)
			requireSignedStatus(f.ctx, t, transport, request("status", []byte(report)), http.StatusOK)
			if err := store.WithTx(f.ctx, f.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
				facts, err := statusfacts.ReadEnrolment(f.ctx, tx, id)
				if err != nil {
					return err
				}
				if !slices.ContainsFunc(facts.Items, func(item statusfacts.Item) bool {
					return item.StatusItem == "device.model.family" && item.State == "reported" && string(item.Value) == fmt.Sprintf("%q", tc.family) && item.ReportID != nil && item.ObservedAt != nil
				}) {
					return fmt.Errorf("signed status did not record %s as the typed model family", tc.family)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			const media = "application/pem"
			assetName, configName := fmt.Sprintf("%s.%d", assetID, i), fmt.Sprintf("%s.%d", configID, i)
			asset, err := engine.Save(f.ctx, declarative.SaveRequest{DeclarationClass: "asset", DeclarationType: assetType, Identifier: assetName, Payload: []byte(`{"Authentication":{"Type":"MDM"}}`), EnrolmentIDs: []uuid.UUID{id}, Asset: &declarative.AssetInput{ContentType: media, Content: anchor}})
			if err != nil {
				t.Fatal(err)
			}
			payload := fmt.Sprintf(`{"CredentialAssetReference":%q}`, assetName)
			if tc.config == watchConfig {
				payload = fmt.Sprintf(`{"EnrollmentProfileURL":"https://%s/watch","AnchorCertificateAssetReferences":[%q]}`, pairingHost, assetName)
			}
			config, err := engine.Save(f.ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: tc.config, Identifier: configName, Payload: []byte(payload), EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				t.Fatal(err)
			}
			activation, err := engine.Save(f.ctx, declarative.SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: configName + ".activate", Payload: []byte(fmt.Sprintf(`{"StandardConfigurations":[%q]}`, configName)), EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				t.Fatal(err)
			}
			listed := manifest()
			var tokens struct {
				SyncTokens struct{ DeclarationsToken string }
			}
			if err := json.Unmarshal(get("tokens", http.StatusOK), &tokens); err != nil || listed.DeclarationsToken == "" || tokens.SyncTokens.DeclarationsToken != listed.DeclarationsToken {
				t.Fatalf("synchronisation token did not match the served manifest: %v", err)
			}
			if !slices.ContainsFunc(listed.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == configName }) {
				t.Fatal("manifest omitted the eligible configuration")
			}
			if body := get("declaration/configuration/"+configName, http.StatusOK); !bytes.Contains(body, []byte(assetName)) {
				t.Fatal("served configuration omitted its anchor reference")
			}
			var file struct {
				Payload struct {
					Reference struct{ DataURL, ContentType string }
				}
			}
			if err := json.Unmarshal(get("declaration/asset/"+assetName, http.StatusOK), &file); err != nil || file.Payload.Reference.DataURL == "" || file.Payload.Reference.ContentType != media {
				t.Fatalf("invalid certificate reference: %+v, %v", file, err)
			}
			fetch := func(cert *x509.Certificate) *httptest.ResponseRecorder {
				r := httptest.NewRequestWithContext(f.ctx, http.MethodGet, file.Payload.Reference.DataURL, nil)
				r.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(cert.Raw))
				w := httptest.NewRecorder()
				listener.ServeHTTP(w, r)
				return w
			}
			served := fetch(cert)
			if served.Code != http.StatusOK || served.Header().Get("Content-Type") != media || !bytes.Equal(served.Body.Bytes(), anchor) {
				t.Fatalf("certificate download = HTTP %d; expected the referenced PEM", served.Code)
			}
			if tc.config == watchConfig {
				roots := x509.NewCertPool()
				if !roots.AppendCertsFromPEM(served.Body.Bytes()) {
					t.Fatal("served Watch enrolment anchor is not a certificate")
				}
				if _, err := profileServer.Verify(x509.VerifyOptions{DNSName: pairingHost, Roots: roots}); err != nil {
					t.Fatalf("fixture profile server does not chain to the delivered anchor: %v", err)
				}
			}
			if phoneCert != nil {
				if w := fetch(phoneCert); w.Code != http.StatusBadRequest || w.Body.Len() != 0 {
					t.Fatalf("iPhone identity fetched another channel's certificate asset: HTTP %d", w.Code)
				}
				// The phone cannot report status for any of the independent channels.
				requireSignedStatus(f.ctx, t, phoneTransport, request("status", []byte(report)), http.StatusBadRequest)
			}
			for _, declaration := range []uuid.UUID{activation, config, asset} {
				if err := engine.Unassign(f.ctx, declaration, id); err != nil {
					t.Fatal(err)
				}
			}
			if after := manifest(); after.DeclarationsToken == listed.DeclarationsToken || slices.ContainsFunc(after.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == configName }) {
				t.Fatal("withdrawal did not change the manifest and remove the configuration")
			}
			get("declaration/configuration/"+configName, http.StatusNotFound)
			if w := fetch(cert); w.Code != http.StatusBadRequest || w.Body.Len() != 0 {
				t.Fatalf("withdrawn asset remained fetchable: HTTP %d", w.Code)
			}
			if i == 0 {
				phoneTransport, phoneCert = transport, cert
			}
		})
		// All later scenarios use the same iPhone identity as the wrong-signer control.
		if i == 0 && phoneCert == nil {
			t.Fatal("pairing iPhone fixture failed")
		}
	}
	for _, product := range []string{"AppleTV14,1", "Watch7,1"} {
		t.Run(product+"-user-enrolment-refused", func(t *testing.T) {
			channel := "fixture-enrolment-" + uuid.NewString()
			transport, _ := issuedLineageSignerWithRightsKind(t, f.h, server, nil, "fixed-user-enrollment", 0)
			// A deliberately unsupported Authenticate shape establishes the
			// synthetic signer association. It must not open an MDM channel.
			requireSignedStatus(f.ctx, t, transport, map[string]any{"MessageType": "Authenticate", "Topic": "com.apple.mgmt.family", "EnrollmentID": channel, "ProductName": product, "OSVersion": "27.0"}, http.StatusOK)
			token := raceToken(t, channel, "family")
			token.Enrollment = mdm.Enrollment{EnrollmentID: channel}
			requireSignedStatus(f.ctx, t, transport, token, http.StatusBadRequest)
			var exists bool
			if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1)`, channel).Scan(&exists); err != nil || exists {
				t.Fatalf("unsupported User Enrollment created a channel: exists=%t, err=%v", exists, err)
			}
		})
	}
}

func assertNoAppleFamilyUserChannel(t *testing.T, graph *ownedCheckinGraph, channel string) {
	t.Helper()
	var enrolled, recordedUser bool
	if err := graph.f.pool.QueryRow(graph.f.ctx, `SELECT
		EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NOT NULL),
		EXISTS(SELECT 1 FROM mdm_users WHERE device_channel_id=$1)`, channel).Scan(&enrolled, &recordedUser); err != nil || enrolled || recordedUser {
		t.Fatalf("unsupported MDM user channel created state: enrolment=%t, user=%t, err=%v", enrolled, recordedUser, err)
	}
}

func fixturePairingServerChain(t *testing.T, host string) ([]byte, *x509.Certificate) {
	t.Helper()
	rootPublic, rootKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic Watch profile root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, rootPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter, DNSNames: []string{host}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, serverPublic, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	server, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), server
}
