package assetdelivery

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestHostedCredentialUpgradePreservesAuthorisedDelivery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if bytes.HasPrefix(step.SQL, []byte("-- brewmdm-migration: seal-mdm-hosted-assets-v1\n")) {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatal("no exact predecessor to the hosted credential conversion")
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := testdb.StartWithSchema(t, prior)
	certificate := testForwardedCertificate(t)
	der, err := base64.StdEncoding.DecodeString(certificate)
	if err != nil {
		t.Fatal(err)
	}
	// Predecessor rows may not match today's credential encoder or media rules.
	raw := []byte("{\n  \"Password\" : \"synthetic fixture\", \"UserName\" : \"example\"\n}\n")
	fixture := seedAssetRepositoryFixture(t, h, "com.apple.asset.credential.userpassword", der, raw)
	pool := h.MigrationPool()
	identity := func() string {
		t.Helper()
		var document string
		if err := pool.QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(d),to_jsonb(r),to_jsonb(a),asset.created_at,
(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.id) FROM mdm_cohort_source_movements AS m))::text
FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
JOIN mdm_declaration_assignments a ON a.declaration_id=d.id
JOIN mdm_declaration_assets asset ON asset.declaration_id=d.id WHERE d.id=$1`, fixture.declarationID).Scan(&document); err != nil {
			t.Fatal(err)
		}
		return document
	}
	before := identity()
	var locator string
	if err := pool.QueryRow(ctx, `SELECT r.payload->'Reference'->>'DataURL' FROM mdm_declarations d
JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, fixture.declarationID).Scan(&locator); err != nil {
		t.Fatal(err)
	}
	bounds := appschema.Bounds{Lock: 5 * time.Second, Statement: 60 * time.Second, Apply: 120 * time.Second}
	if _, err := appschema.ApplyWithReport(ctx, pool, target, bounds); !errors.Is(err, brewcrypto.ErrEnvelopeUnavailable) {
		t.Fatalf("migration without custody = %v", err)
	}
	var have, digest string
	if err := pool.QueryRow(ctx, `SELECT convert_from(content, 'UTF8'), (SELECT digest FROM brewmdm_schema_state WHERE singleton)
FROM mdm_declaration_assets WHERE declaration_id=$1`, fixture.declarationID).Scan(&have, &digest); err != nil || have != string(raw) || digest != prior.HexDigest() {
		t.Fatal("refused migration changed predecessor data or digest")
	}
	old := brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x35}, brewcrypto.KeyBytes)}
	keys, err := brewcrypto.NewStaticKeyCustody(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := appschema.ApplyWithAssetKeysReport(ctx, pool, target, bounds, keys); err != nil {
		t.Fatal(err)
	}
	if after := identity(); before != after {
		t.Fatal("migration changed declaration, token, assignment, creation time or movement history")
	}

	var packed, storedHash []byte
	var version int32
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT content,content_sha256,content_key_version FROM mdm_declaration_assets WHERE declaration_id=$1`, fixture.declarationID).Scan(&packed, &storedHash, &version); err != nil {
		t.Fatal(err)
	}
	rawHash, packedHash := sha256.Sum256(raw), sha256.Sum256(packed)
	if bytes.Contains(packed, raw) || bytes.Equal(storedHash, rawHash[:]) || !bytes.Equal(storedHash, packedHash[:]) || version != 1 {
		t.Fatal("asset storage still reveals the predecessor content or digest")
	}
	var enrolmentID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT enrolment_id FROM mdm_declaration_assignments WHERE declaration_id=$1`, fixture.declarationID).Scan(&enrolmentID); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false)
	if asset, err := engine.Asset(ctx, enrolmentID, "com.example.asset."+fixture.declarationID.String()); !errors.Is(err, declarative.ErrDeclarationNotFound) || len(asset.Bytes) != 0 {
		t.Fatal("ordinary declaration engine recovered credential bytes")
	}

	next := brewcrypto.WrappingKey{Version: 2, Material: bytes.Repeat([]byte{0x56}, brewcrypto.KeyBytes)}
	rotated, err := brewcrypto.NewStaticKeyCustody(next, old)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := LoadHostedAssetCipher(ctx, h.AssetPool(), rotated)
	if err != nil {
		t.Fatal(err)
	}
	read := func(repository *PostgresRepository, certificate string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, locator, nil)
		request.Header.Set(certificateHeader, certificate)
		response := httptest.NewRecorder()
		NewHandler(repository).ServeHTTP(response, request)
		return response
	}
	response := read(fixture.repository.WithHostedAssetCipher(cipher), certificate)
	if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), raw) || response.Header().Get("Content-Type") != "text/plain" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("assigned old locator with rotated keyring returned status %d", response.Code)
	}
	if response := read(fixture.repository, ""); response.Code != http.StatusBadRequest || response.Body.Len() != 0 {
		t.Fatal("credential listener served unauthenticated bytes")
	}
	if response := read(fixture.repository.WithHostedAssetCipher(nil), certificate); response.Code != http.StatusServiceUnavailable || response.Body.Len() != 0 {
		t.Fatal("credential listener fell back without custody")
	}
	version, rewrapped, err := cipher.Rewrap(rand.Reader, fixture.declarationID, "text/plain", version, packed)
	if err != nil || version != 2 || !bytes.Equal(rewrapped[len(rewrapped)-len(raw):], packed[len(packed)-len(raw):]) {
		t.Fatal("rewrap changed content ciphertext or failed to advance the wrapping key")
	}
	writeEnvelope := func(packed []byte) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE mdm_declaration_assets SET content=$2, content_sha256=sha256($2::bytea), content_key_version=$3 WHERE declaration_id=$1`, fixture.declarationID, packed, version); err != nil {
			t.Fatal(err)
		}
	}
	writeEnvelope(rewrapped)
	newOnly, err := brewcrypto.NewStaticKeyCustody(next)
	if err != nil {
		t.Fatal(err)
	}
	retired, err := LoadHostedAssetCipher(ctx, h.AssetPool(), newOnly)
	if err != nil {
		t.Fatal(err)
	}
	if response := read(fixture.repository.WithHostedAssetCipher(retired), certificate); response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), raw) {
		t.Fatal("the old locator did not serve exact bytes after key retirement")
	}
	rewrapped[len(rewrapped)-1] ^= 1
	writeEnvelope(rewrapped)
	if response := read(fixture.repository, certificate); response.Code != http.StatusServiceUnavailable || response.Body.Len() != 0 {
		t.Fatal("credential listener trusted a replacement storage checksum over the envelope tag")
	}
}
