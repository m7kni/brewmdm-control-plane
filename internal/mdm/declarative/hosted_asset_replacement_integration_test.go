package declarative

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// A hosted file is replaced under its stable declaration identifier. The new
// revision names new bytes, the revision it replaces keeps its bytes and
// Reference, and credential bytes stay sealed under the revision that holds them.
func TestHostedAssetReplacementKeepsIdentifierAndPriorRevisionBytes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newOperatorFixture(t, false)
	pool := f.harness.AdminPool()
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE id=$2`, []byte(`{"supported-payloads":{"declarations":{"assets":["com.apple.asset.credential.acme","com.apple.asset.data"]}}}`), f.enrolmentA); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, f.harness, f.enrolmentA)
	cipher := fixtureHostedAssetCipher(t, f.harness)
	service := NewOperatorService(f.harness.ApplicationPool(), audit.NewPostgresAppender(), false, accountAssetOrigin).WithHostedAssetCipher(cipher)
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)

	acme := func(client string) []byte {
		return []byte(`{"ClientIdentifier":"` + client + `","DirectoryURL":"https://example.test/acme/directory","KeyType":"ECSECPrimeRandom","KeySize":256,"HardwareBound":false,"Subject":[[["CN","fixture"]]]}`)
	}
	for _, tc := range []struct {
		name, kind, media string
		first, second     []byte
		protected         bool
	}{
		{"data", "com.apple.asset.data", "text/plain", []byte("first synthetic bytes"), []byte("second synthetic bytes"), false},
		{"credential", "com.apple.asset.credential.acme", "application/json", acme("first"), acme("second"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identifier := "com.example.replace." + tc.name
			created, err := service.Save(ctx, f.session, OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: tc.kind, Identifier: identifier,
				Payload: []byte(`{}`), EnrolmentIDs: []string{f.enrolmentA.String()}, Asset: &OperatorAssetInput{ContentType: tc.media, Content: tc.first}}, "fixture-replace-create-"+uuid.NewString())
			if err != nil || created.Status != 200 {
				t.Fatalf("create status=%d error=%v", created.Status, err)
			}
			var declaration string
			if err := pool.QueryRow(ctx, `SELECT id::text FROM mdm_declarations WHERE identifier=$1`, identifier).Scan(&declaration); err != nil {
				t.Fatal(err)
			}
			current := func() (revision, token string, payload []byte) {
				t.Helper()
				if err := pool.QueryRow(ctx, `SELECT r.id::text, r.server_token, r.payload FROM mdm_declarations d
JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, declaration).Scan(&revision, &token, &payload); err != nil {
					t.Fatal(err)
				}
				return revision, token, payload
			}
			firstRevision, firstToken, firstPayload := current()

			replace := OperatorSaveRequest{DeclarationID: declaration, DeclarationClass: "asset", DeclarationType: tc.kind, Identifier: identifier,
				Payload: []byte(`{}`), Asset: &OperatorAssetInput{ContentType: tc.media, Content: tc.second}}
			key := "fixture-replace-" + uuid.NewString()
			replaced, err := service.Save(ctx, f.session, replace, key)
			if err != nil || replaced.Status != 200 {
				t.Fatalf("replacement status=%d error=%v", replaced.Status, err)
			}
			assertHostedSaveReplay(t, f, service, replace, key, replaced)

			secondRevision, secondToken, secondPayload := current()
			if secondRevision == firstRevision || secondToken == firstToken {
				t.Fatal("replacement did not select a new revision with a new token")
			}
			var reference struct {
				Reference      map[string]json.RawMessage
				Authentication struct{ Type string }
			}
			if err := json.Unmarshal(secondPayload, &reference); err != nil || reference.Authentication.Type != "MDM" ||
				string(reference.Reference["DataURL"]) != `"`+accountAssetOrigin+"/mdm/v1/assets/"+secondRevision+`"` {
				t.Fatal("replacement Reference does not name its own revision")
			}
			var preserved []byte
			if err := pool.QueryRow(ctx, `SELECT payload FROM mdm_declaration_revisions WHERE id=$1`, firstRevision).Scan(&preserved); err != nil || !bytes.Equal(preserved, firstPayload) {
				t.Fatal("replacement changed the revision it replaced")
			}

			var media string
			var stored []byte
			var version *int32
			if err := pool.QueryRow(ctx, `SELECT content_type, content, content_key_version FROM mdm_declaration_asset_revisions WHERE revision_id=$1`, secondRevision).Scan(&media, &stored, &version); err != nil {
				t.Fatal(err)
			}
			if media != tc.media {
				t.Fatalf("replacement media type = %q, want %q", media, tc.media)
			}
			if tc.protected {
				if version == nil || bytes.Contains(stored, tc.second) {
					t.Fatal("credential replacement was not sealed")
				}
				opened, err := cipher.Open(uuid.MustParse(secondRevision), media, *version, stored)
				if err != nil || !bytes.Equal(opened, tc.second) {
					t.Fatal("sealed replacement does not open under its own revision")
				}
				if _, err := cipher.Open(uuid.MustParse(declaration), media, *version, stored); err == nil {
					t.Fatal("sealed replacement opened under the declaration binding")
				}
				assertStoredHostedAsset(t, f.harness, cipher, identifier, tc.media, tc.first)
				return
			}
			if version != nil || !bytes.Equal(stored, tc.second) {
				t.Fatal("ordinary replacement bytes were not stored exactly")
			}
			read, err := engine.Asset(ctx, f.enrolmentA, identifier)
			if err != nil || !bytes.Equal(read.Bytes, tc.second) {
				t.Fatal("ordinary reader did not return the current revision's bytes")
			}
			var original []byte
			if err := pool.QueryRow(ctx, `SELECT content FROM mdm_declaration_assets WHERE declaration_id=$1`, declaration).Scan(&original); err != nil || !bytes.Equal(original, tc.first) {
				t.Fatal("replacement changed the file saved with the declaration")
			}
		})
	}
}
