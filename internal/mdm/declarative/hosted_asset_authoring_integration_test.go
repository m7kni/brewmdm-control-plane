package declarative

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

func TestHostedAssetAuthoringSeparatesCredentialAndOrdinaryMetadata(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newOperatorFixture(t, false)
	pool := f.harness.AdminPool()
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities=$1::jsonb WHERE id=$2`, []byte(`{"supported-payloads":{"declarations":{"assets":["com.apple.asset.credential.acme","com.apple.asset.credential.certificate","com.apple.asset.data"]}}}`), f.enrolmentA); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, f.harness, f.enrolmentA)
	cipher := fixtureHostedAssetCipher(t, f.harness)
	service := NewOperatorService(f.harness.ApplicationPool(), audit.NewPostgresAppender(), false, accountAssetOrigin).WithHostedAssetCipher(cipher)
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)

	assertReference := func(t *testing.T, id, media string, wantIntegrity bool, content []byte) {
		t.Helper()
		var raw []byte
		if err := pool.QueryRow(ctx, `SELECT r.payload FROM mdm_declarations d
JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, id).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var payload struct {
			Reference      map[string]json.RawMessage
			Authentication struct{ Type string }
		}
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		ref := payload.Reference
		if string(ref["DataURL"]) != `"`+accountAssetOrigin+"/mdm/v1/assets/"+id+`"` || string(ref["ContentType"]) != `"`+media+`"` || payload.Authentication.Type != "MDM" {
			t.Fatal("saved asset lost its exact MDM locator or media type")
		}
		if !wantIntegrity {
			if len(ref) != 2 {
				t.Fatal("credential Reference carries more than its locator and media type")
			}
			return
		}
		digest := sha256.Sum256(content)
		var size int
		if err := json.Unmarshal(ref["Size"], &size); err != nil || size != len(content) || string(ref["Hash-SHA-256"]) != `"`+hex.EncodeToString(digest[:])+`"` {
			t.Fatal("ordinary Reference lost its exact size or digest")
		}
	}

	acme := []byte(`{"ClientIdentifier":"fixture","DirectoryURL":"https://example.test/acme/directory","KeyType":"ECSECPrimeRandom","KeySize":256,"HardwareBound":false,"Subject":[[["CN","fixture"]]]}`)
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: declarativeSignerDER})
	for _, tc := range []struct {
		name, kind, media string
		content           []byte
		protected         bool
	}{
		{"acme", "com.apple.asset.credential.acme", "application/json", acme, true},
		{"certificate", "com.apple.asset.credential.certificate", "application/pem", certificate, true},
		{"data", "com.apple.asset.data", "text/plain", []byte("synthetic ordinary bytes"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identifier := "com.example.hosted." + tc.name
			content := tc.content
			t.Run("new upload", func(t *testing.T) {
				request := OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: tc.kind, Identifier: identifier,
					Payload: []byte(`{}`), EnrolmentIDs: []string{f.enrolmentA.String()}, Asset: &OperatorAssetInput{ContentType: tc.media, Content: content}}
				key := "fixture-hosted-save-" + uuid.NewString()
				first, err := service.Save(ctx, f.session, request, key)
				if err != nil || first.Status != 200 {
					t.Fatalf("hosted save status=%d error=%v", first.Status, err)
				}
				var id string
				if err := pool.QueryRow(ctx, `SELECT id::text FROM mdm_declarations WHERE identifier=$1`, identifier).Scan(&id); err != nil {
					t.Fatal(err)
				}
				assertReference(t, id, tc.media, !tc.protected, content)
				ordinary, err := engine.Asset(ctx, f.enrolmentA, identifier)
				if tc.protected {
					assertStoredHostedAsset(t, f.harness, cipher, identifier, tc.media, content)
					if !errors.Is(err, ErrDeclarationNotFound) || len(ordinary.Bytes) != 0 {
						t.Fatal("ordinary read returned credential bytes")
					}
				} else if err != nil || ordinary.ContentType != tc.media || !bytes.Equal(ordinary.Bytes, content) {
					t.Fatal("ordinary asset no longer round-trips through the ordinary reader")
				}
				assertHostedSaveReplay(t, f, service, request, key, first)
			})
			if !tc.protected {
				return
			}

			t.Run("metadata-only edit", func(t *testing.T) {
				// An independent declaration represents a sealed file whose current
				// immutable revision predates omission of the Reference verifiers.
				legacyID, legacyRevision := uuid.New(), uuid.New()
				legacyIdentifier := identifier + ".legacy"
				legacyLocator := accountAssetOrigin + "/mdm/v1/assets/" + legacyID.String()
				legacy, err := json.Marshal(map[string]any{
					"Reference": map[string]any{"DataURL": legacyLocator, "ContentType": tc.media, "Size": 9,
						"Hash-SHA-256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
					"Authentication": map[string]any{"Type": "MDM"},
				})
				if err != nil {
					t.Fatal(err)
				}
				version, sealed, err := cipher.Seal(rand.Reader, legacyID, tc.media, content)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier) VALUES ($1,'asset',$2,$3)`, legacyID, tc.kind, legacyIdentifier); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_assets (declaration_id,content_type,content,content_length,content_sha256,content_key_version)
VALUES ($1,$2,$3,octet_length($3::bytea),sha256($3::bytea),$4)`, legacyID, tc.media, sealed, version); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_revisions (id,declaration_id,payload) VALUES ($1,$2,$3::jsonb)`, legacyRevision, legacyID, legacy); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `WITH selected AS (UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1 RETURNING id)
INSERT INTO mdm_declaration_assignments (id,declaration_id,enrolment_id) SELECT $3,id,$4 FROM selected`, legacyID, legacyRevision, uuid.New(), f.enrolmentA); err != nil {
					t.Fatal(err)
				}
				history := func() string {
					var row string
					if err := pool.QueryRow(ctx, `SELECT jsonb_build_array(to_jsonb(r), to_jsonb(a))::text FROM mdm_declaration_revisions r
JOIN mdm_declaration_assets a USING (declaration_id) WHERE r.id=$1`, legacyRevision).Scan(&row); err != nil {
						t.Fatal(err)
					}
					return row
				}
				before := history()
				edit := OperatorSaveRequest{DeclarationID: legacyID.String(), DeclarationClass: "asset", DeclarationType: tc.kind, Identifier: legacyIdentifier,
					Payload: []byte(`{}`), DisplayName: "Synthetic metadata edit"}
				if tc.name == "acme" {
					edit.Payload = []byte(`{"Accessible":"AfterFirstUnlock"}`)
				}
				editKey := "fixture-hosted-edit-" + uuid.NewString()
				edited, err := service.Save(ctx, f.session, edit, editKey)
				if err != nil || edited.Status != 200 {
					t.Fatalf("metadata revision status=%d error=%v", edited.Status, err)
				}
				assertReference(t, legacyID.String(), tc.media, false, nil)
				assertHostedSaveReplay(t, f, service, edit, editKey, edited)
				if history() != before {
					t.Fatal("metadata edit changed the immutable predecessor or hosted file")
				}
			})
		})
	}
}

func assertHostedSaveReplay(t *testing.T, f operatorFixture, service *OperatorService, request OperatorSaveRequest, key string, first OperatorResult) {
	t.Helper()
	ctx := t.Context()
	before := operatorEffects(t, f)
	if replay, err := service.Save(ctx, f.session, request, key); err != nil || replay.Status != first.Status || !bytes.Equal(replay.Body, first.Body) {
		t.Fatalf("exact authorised replay did not return the original result: %v", err)
	}
	changed := request
	if changed.Asset == nil {
		changed.DisplayName += " changed"
	} else {
		asset := *changed.Asset
		asset.Content = append(bytes.Clone(asset.Content), ' ')
		changed.Asset = &asset
	}
	if _, err := service.Save(ctx, f.session, changed, key); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("same key with changed request: %v, want conflict", err)
	}
	invalid := f.session
	invalid.ID = uuid.NewString()
	if _, err := service.Save(ctx, invalid, request, key); !errors.Is(err, ErrOperatorForbidden) {
		t.Fatalf("replay without a current session: %v, want forbidden", err)
	}
	requireOperatorEffectsUnchanged(t, f, before)
}
