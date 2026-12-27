package assetdelivery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

func TestSealedAssetRevisionRequiresExactIssuance(t *testing.T) {
	t.Parallel()
	const assetType = "com.apple.asset.credential.acme"
	// The HTTP listener parses X.509 before the repository can match the exact DER.
	certificate := testForwardedCertificate(t)
	der, err := base64.StdEncoding.Strict().DecodeString(certificate)
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, currentAssetSchemaSource(t))
	fixture := seedAssetRepositoryFixture(t, harness, assetType, der, []byte("asset bytes"))
	ctx := context.Background()
	instance, err := brewcrypto.ParseInstanceIdentity(uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	first := brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x33}, brewcrypto.KeyBytes)}
	key, err := brewcrypto.NewStaticKeyCustody(first)
	if err != nil {
		t.Fatal(err)
	}
	receiptKeys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x55}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	var identifier string
	var enrolmentID uuid.UUID
	app := fixture.harness.ApplicationPool()
	if err := app.QueryRow(ctx, `SELECT declaration.identifier, assignment.enrolment_id FROM mdm_declarations declaration
JOIN mdm_declaration_assignments assignment ON assignment.declaration_id = declaration.id WHERE declaration.id=$1`, fixture.declarationID).Scan(&identifier, &enrolmentID); err != nil {
		t.Fatal(err)
	}
	actor := uuid.New()
	if _, err := rolefixture.Create(ctx, fixture.harness.MigrationPool(), rolefixture.RoleSpec{UserID: actor, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	const contentType = "application/json"
	const assetOrigin = "https://assets.example.test"
	const plaintextMarker = "synthetic private marker"
	makeSave := func(content string) declarative.SealedAssetSave {
		requestID := uuid.New()
		return declarative.SealedAssetSave{Actor: actor, DeclarationID: fixture.declarationID, RevisionID: uuid.New(),
			ReceiptID: sha256.Sum256(requestID[:]),
			Metadata:  declarative.SealedAssetMetadata{Accessible: declarative.AssetAccessibilityAfterFirstUnlock},
			Upload:    declarative.AssetInput{ContentType: contentType, Content: []byte(content)}}
	}
	save := func(input declarative.SealedAssetSave, custody brewcrypto.KeyCustody) (declarative.Response, string) {
		t.Helper()
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		payload, err := declarative.PrepareAndSealAssetRevision(ctx, tx, custody, receiptKeys, instance, assetOrigin, input)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(payload, []byte("/mdm/v1/assets/"+input.RevisionID.String())) || bytes.Contains(payload, []byte("Hash-SHA-256")) || bytes.Contains(payload, input.Upload.Content) {
			t.Fatal("credential reference did not use a revision locator without a plaintext verifier")
		}
		var token, persisted string
		if err := tx.QueryRow(ctx, `SELECT server_token, payload::text FROM mdm_declaration_revisions WHERE id=$1`, input.RevisionID).Scan(&token, &persisted); err != nil {
			t.Fatal(err)
		}
		var metadata struct{ Accessible string }
		if err := json.Unmarshal([]byte(persisted), &metadata); err != nil || metadata.Accessible != "AfterFirstUnlock" || bytes.Contains([]byte(persisted), []byte(plaintextMarker)) {
			t.Fatal("persisted revision did not carry only non-secret metadata")
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, input.RevisionID, fixture.declarationID); err != nil {
			t.Fatal(err)
		}
		manifest := declarative.BuildManifest(declarative.Snapshot{Assets: []declarative.Item{{Identifier: identifier, ServerToken: token}}})
		manifestBytes, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_declaration_manifests (enrolment_id,declarations_token,manifest,manifest_generation)
VALUES ($1,$2,$3,1) ON CONFLICT (enrolment_id) DO UPDATE SET declarations_token=EXCLUDED.declarations_token,
manifest=EXCLUDED.manifest,manifest_generation=mdm_enrolment_declaration_manifests.manifest_generation+1`, enrolmentID, manifest.DeclarationsToken, manifestBytes); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(struct {
			Type, Identifier, ServerToken string
			Payload                       json.RawMessage
		}{assetType, identifier, token, payload})
		if err != nil {
			t.Fatal(err)
		}
		return declarative.Response{ContentType: contentType, Body: body}, token
	}
	request := declarative.Request{EnrolmentID: enrolmentID, SignerCertificateDER: fixture.certificate,
		Channel: mdmboundary.EnrolmentChannel{NormalisedID: fixture.device, DeviceChannelID: fixture.device, Type: "device"}}
	setGeneration := func(generation any) {
		t.Helper()
		if _, err := fixture.harness.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET authentication_generation=$1 WHERE device_channel_id=$2`, generation, fixture.device); err != nil {
			t.Fatal(err)
		}
	}
	issue := func(t *testing.T, response declarative.Response, want bool) {
		t.Helper()
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolmentID}})
		if err != nil {
			t.Fatal(err)
		}
		got, err := declarative.RecordIssuedAssetRevision(ctx, tx, scope, request, response)
		if err != nil || got != want {
			t.Fatalf("issuance = %t, %v; want %t", got, err, want)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	original := makeSave(`{"ClientIdentifier":"` + plaintextMarker + `"}`)
	for _, tc := range []struct {
		name string
		edit func(*declarative.SealedAssetSave)
	}{
		{"out-of-contract accessibility", func(input *declarative.SealedAssetSave) {
			input.Metadata.Accessible = declarative.AssetAccessibility(255)
		}},
		{"out-of-contract media type", func(input *declarative.SealedAssetSave) {
			input.Upload.ContentType += `; name="` + plaintextMarker + `"`
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := makeSave(string(original.Upload.Content))
			tc.edit(&input)
			tx, err := app.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = declarative.PrepareAndSealAssetRevision(ctx, tx, key, receiptKeys, instance, assetOrigin, input)
			if err == nil {
				t.Fatal("out-of-contract declaration metadata was accepted")
			}
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_revisions WHERE id=$1)`, input.RevisionID).Scan(&exists); err != nil || exists {
				t.Fatal("refused metadata left a persisted revision")
			}
		})
	}
	response, token := save(original, key)
	duplicate := makeSave(`{"ClientIdentifier":"synthetic duplicate"}`)
	duplicate.ReceiptID = original.ReceiptID
	duplicateTx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = duplicateTx.Rollback(ctx) }()
	var duplicateErr *pgconn.PgError
	if _, err := declarative.PrepareAndSealAssetRevision(ctx, duplicateTx, key, receiptKeys, instance, assetOrigin, duplicate); !errors.As(err, &duplicateErr) || duplicateErr.ConstraintName != "mdm_sealed_asset_save_receipts_pkey" {
		t.Fatal("duplicate sealed save did not refuse without replay")
	}
	var partial bool
	if err := duplicateTx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_revisions WHERE id=$1)`, duplicate.RevisionID).Scan(&partial); err != nil || partial {
		t.Fatal("refused save did not roll back its partial revision")
	}
	if err := duplicateTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var ciphertext []byte
	if err := app.QueryRow(ctx, `SELECT content_ciphertext FROM mdm_sealed_asset_revisions WHERE revision_id=$1`, original.RevisionID).Scan(&ciphertext); err != nil || bytes.Contains(ciphertext, original.Upload.Content) {
		t.Fatal("ordinary database read did not return ciphertext only")
	}
	repository := NewIssuedRevisionRepository(fixture.harness.AssetPool(), key, instance)
	refuse := func(id uuid.UUID) {
		t.Helper()
		asset, err := repository.Asset(ctx, id, fixture.certificate, fixture.digest)
		if !errors.Is(err, ErrRefused) || len(asset.Bytes) != 0 {
			t.Fatalf("expected refusal without content, got %v", err)
		}
	}
	refuse(fixture.declarationID)
	refuse(original.RevisionID)
	setGeneration(nil)
	issue(t, response, false)
	setGeneration(uuid.New())
	wrong := declarative.Response{ContentType: response.ContentType, Body: bytes.Replace(response.Body, []byte(original.RevisionID.String()), []byte(uuid.NewString()), 1)}
	issue(t, wrong, false)
	wrong.Body = bytes.Replace(response.Body, []byte(contentType), []byte("text/plain"), 1)
	issue(t, wrong, false)
	refuse(original.RevisionID)
	encoded, err := declarative.NewPostgresEngine(app, false, assetOrigin).ServeSealedAssetDeclaration(ctx, request, identifier)
	if err != nil {
		t.Fatalf("encode issued declaration: %v", err)
	}
	if bytes.Contains(encoded.Body, []byte(plaintextMarker)) || !bytes.Contains(encoded.Body, []byte("/mdm/v1/assets/"+original.RevisionID.String())) || !bytes.Contains(encoded.Body, []byte(`"Accessible":"AfterFirstUnlock"`)) {
		t.Fatal("encoded declaration did not contain only the issued reference and non-secret metadata")
	}
	asset, err := repository.Asset(ctx, original.RevisionID, fixture.certificate, fixture.digest)
	if err != nil || asset.ContentType != contentType || asset.Length != int64(len(original.Upload.Content)) || !bytes.Equal(asset.Bytes, original.Upload.Content) {
		t.Fatalf("authorised revision did not return its exact bytes: %v", err)
	}
	setGeneration(uuid.New()) // Same signer and assignment, but no current receipt.
	refuse(original.RevisionID)
	issue(t, response, true)
	second := brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x44}, brewcrypto.KeyBytes)}
	rotating, err := brewcrypto.NewStaticKeyCustody(second, first)
	if err != nil {
		t.Fatal(err)
	}
	rotateTx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rotateTx.Rollback(ctx) }()
	if err := declarative.RewrapSealedAssetRevision(ctx, rotateTx, rotating, instance, original.RevisionID); err != nil {
		t.Fatal(err)
	}
	if err := rotateTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var rotatedCiphertext []byte
	if err := app.QueryRow(ctx, `SELECT content_ciphertext FROM mdm_sealed_asset_revisions WHERE revision_id=$1`, original.RevisionID).Scan(&rotatedCiphertext); err != nil || !bytes.Equal(ciphertext, rotatedCiphertext) {
		t.Fatal("wrapping-key rotation changed the immutable ciphertext")
	}
	currentOnly, err := brewcrypto.NewStaticKeyCustody(second)
	if err != nil {
		t.Fatal(err)
	}
	repository = NewIssuedRevisionRepository(fixture.harness.AssetPool(), currentOnly, instance)
	asset, err = repository.Asset(ctx, original.RevisionID, fixture.certificate, fixture.digest)
	if err != nil || !bytes.Equal(asset.Bytes, original.Upload.Content) {
		t.Fatalf("rotated asset did not return its original bytes: %v", err)
	}
	replacement := makeSave(`{"ClientIdentifier":"synthetic replacement"}`)
	replacementResponse, replacementToken := save(replacement, currentOnly)
	if token == replacementToken {
		t.Fatal("replacement did not get a fresh server token")
	}
	refuse(original.RevisionID)
	refuse(replacement.RevisionID)

	// This listener uses the isolated issued-revision repository. The serving
	// daemon still uses the legacy declaration locator, not this composition.
	t.Run("synthetic-credential-replacement", func(t *testing.T) {
		locator := func(declaration declarative.Response, revision uuid.UUID) string {
			t.Helper()
			var document struct {
				Payload struct {
					Reference struct{ DataURL string }
				}
			}
			if err := json.Unmarshal(declaration.Body, &document); err != nil {
				t.Fatal("invalid synthetic declaration response")
			}
			if document.Payload.Reference.DataURL != assetOrigin+assetPathPrefix+revision.String() {
				t.Fatal("synthetic declaration did not link the expected revision locator")
			}
			return document.Payload.Reference.DataURL
		}
		originalLocator := locator(encoded, original.RevisionID)
		replacementLocator := locator(replacementResponse, replacement.RevisionID)
		listener := NewHandler(repository)
		fetch := func(dataURL string) *httptest.ResponseRecorder {
			request := httptest.NewRequest(http.MethodGet, dataURL, nil)
			request.Header.Set(certificateHeader, certificate)
			response := httptest.NewRecorder()
			listener.ServeHTTP(response, request)
			return response
		}
		assertRefused := func(dataURL string) {
			t.Helper()
			if response := fetch(dataURL); response.Code != http.StatusBadRequest || response.Body.Len() != 0 {
				t.Fatalf("credential locator did not return empty HTTP 400: HTTP %d", response.Code)
			}
		}
		assertRefused(replacementLocator)
		issue(t, replacementResponse, true)
		assertRefused(originalLocator)
		response := fetch(replacementLocator)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != contentType ||
			response.Header().Get("Content-Length") != strconv.Itoa(len(replacement.Upload.Content)) ||
			response.Header().Get("Cache-Control") != "no-store" || !bytes.Equal(response.Body.Bytes(), replacement.Upload.Content) {
			t.Fatalf("issued replacement did not return the exact synthetic credential and headers: HTTP %d", response.Code)
		}
	})
}
