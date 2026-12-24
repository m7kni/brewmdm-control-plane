package profiles

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiledelivery"
)

func TestLegacyProfileReferenceXMLMedia(t *testing.T) {
	t.Parallel()
	const origin = "https://profiles.example.test"
	const media = "application/xml"
	for _, tc := range []struct{ name, configuration, visibleName string }{
		{"ordinary", "com.apple.configuration.legacy", ""},
		{"interactive", "com.apple.configuration.legacy.interactive", "Optional settings"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			h := startProfileSchemaWithLedger(t)
			pool := h.ApplicationPool()
			owner := seedProfileOwner(ctx, t, h)
			id := seedProfileDeliveryTarget(ctx, t, h)
			var channel string
			if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, id).Scan(&channel); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=$1`, channel); err != nil {
				t.Fatal(err)
			}
			capabilities := `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["` + tc.configuration + `"],"assets":["com.apple.asset.data"]}}}`
			if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2::jsonb WHERE id=$1`, id, capabilities); err != nil {
				t.Fatal(err)
			}
			seedProfileCapabilityReport(ctx, t, h, id)
			if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, id); err != nil {
				t.Fatal(err)
			}
			certDigest := sha256.Sum256(profileStatusSignerDER)
			if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,clock_timestamp()+interval '1 hour',$3)`, certDigest[:], profileStatusSignerDER, channel); err != nil {
				t.Fatal(err)
			}
			store := NewPostgresStore(pool, audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: origin})
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			upload := func(raw []byte, key string) (Delivery, error) {
				if tc.visibleName != "" {
					return service.UploadInteractive(ctx, owner, id.String(), raw, key, tc.visibleName)
				}
				return service.Upload(ctx, owner, id.String(), raw, key)
			}
			if _, err := upload([]byte(`<not-a-plist/>`), "invalid-profile-media"); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("non-plist upload error = %v, want invalid profile", err)
			}
			raw := []byte(validProfileXML() + "\n")
			delivery, err := upload(raw, "referenced-profile-media")
			if err != nil {
				t.Fatal(err)
			}
			engine := declarative.NewPostgresEngine(pool, false)
			read := func(endpoint string, value any) {
				t.Helper()
				response, err := engine.Serve(ctx, declarative.Request{EnrolmentID: id, Channel: mdm.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, Endpoint: endpoint, SignerCertificateDER: profileStatusSignerDER})
				if err != nil {
					t.Fatalf("serve %s: %v", endpoint, err)
				}
				if err := json.Unmarshal(response.Body, value); err != nil {
					t.Fatalf("decode %s: %v", endpoint, err)
				}
			}
			var manifest declarative.Manifest
			read("declaration-items", &manifest)
			if len(manifest.Declarations.Configurations) != 1 || len(manifest.Declarations.Assets) != 1 {
				t.Fatal("manifest did not contain one profile configuration and its asset")
			}
			configuration, item := manifest.Declarations.Configurations[0], manifest.Declarations.Assets[0]
			var config struct {
				Type, ServerToken string
				Payload           struct{ ProfileURL, ProfileAssetReference, VisibleName string }
			}
			read("declaration/configuration/"+configuration.Identifier, &config)
			if config.Type != tc.configuration || config.ServerToken != configuration.ServerToken || config.Payload.ProfileURL != "" || config.Payload.ProfileAssetReference != item.Identifier || config.Payload.VisibleName != tc.visibleName {
				t.Fatal("configuration does not reference the manifest asset with the expected presentation")
			}
			var asset struct {
				ServerToken string
				Payload     struct {
					Authentication struct{ Type string }
					Reference      struct {
						ContentType, DataURL string
						Size                 int
						Digest               string `json:"Hash-SHA-256"`
					}
				}
			}
			read("declaration/asset/"+item.Identifier, &asset)
			ref := asset.Payload.Reference
			digest := sha256.Sum256(raw)
			if asset.ServerToken != item.ServerToken || asset.Payload.Authentication.Type != "MDM" || ref.DataURL != origin+"/mdm/v1/profiles/"+delivery.ProfileID || ref.Size != len(raw) || ref.Digest != hex.EncodeToString(digest[:]) {
				t.Fatal("asset does not bind the uploaded profile bytes, origin and MDM authentication")
			}
			if ref.ContentType != media {
				t.Errorf("published ContentType = %q, want %q", ref.ContentType, media)
			}
			handler := profiledelivery.NewHandler(profiledelivery.NewPostgresRepository(h.AssetPool(), origin))
			fetch := func(cert []byte) *httptest.ResponseRecorder {
				request := httptest.NewRequest(http.MethodGet, ref.DataURL, nil)
				if len(cert) != 0 {
					request.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(cert))
				}
				response := httptest.NewRecorder()
				handler.ServeHTTP(response, request)
				return response
			}
			if denied := fetch(nil); denied.Code != http.StatusBadRequest || denied.Body.Len() != 0 {
				t.Fatal("an unauthenticated fetch was not refused")
			}
			served := fetch(profileStatusSignerDER)
			if served.Code != http.StatusOK || !bytes.Equal(served.Body.Bytes(), raw) || served.Header().Get("Content-Length") != strconv.Itoa(len(raw)) || served.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("authenticated profile fetch: HTTP %d, expected exact uploaded bytes and no-store", served.Code)
			}
			if got := served.Header().Get("Content-Type"); got != media {
				t.Errorf("served Content-Type = %q, want %q", got, media)
			}
		})
	}
}
