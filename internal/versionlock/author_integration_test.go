package versionlock

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/versionlock"
)

func TestAuthorPersistsOnlyVerifiedAdvisoryManifest(t *testing.T) {
	src, err := schema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, src).ApplicationPool()
	ctx := context.Background()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner, sid, brewfile := uuid.New(), uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
	token, csrf := sha256.Sum256([]byte("version-lock-author-token")), sha256.Sum256([]byte("version-lock-author-csrf"))
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,now(),now(),now()+interval '15 minutes',now()+interval '1 hour')`, sid, owner, token[:], csrf[:])
	testdb.SignIn(ctx, t, pool, sid)
	source := []byte(`brew "fixture-root"`)
	digest := sha256.Sum256(source)
	exec(`INSERT INTO brewfiles(id,name,source,source_digest,created_by_user_id,created_at,updated_at) VALUES($1,'Author fixture',$2,$3,$4,now(),now())`, brewfile, source, digest[:], owner)
	const (
		fallbackTag      = ":arm64_sonoma"
		fallbackChecksum = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		rootChecksum     = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		allChecksum      = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		tapCommit        = "1111111111111111111111111111111111111111"
	)
	payload := `{"formula_tap_git_head":"` + tapCommit + `","metadata":{"generated_at":1787572800,"bottle_tag":"arm64_sequoia"},"formulae":{
 "fixture-root":{"stable_version":"1.0","stable_dependencies":["fixture-dependency","fixture-all"],"bottle_checksum":"` + rootChecksum + `"},
 "fixture-dependency":{"stable_version":"2.0","stable_uses_from_macos":[["fixture-system",{":since":":sequoia"}]],"bottle_tag":"` + fallbackTag + `","bottle_checksum":"` + fallbackChecksum + `"},
 "fixture-all":{"stable_version":"3.0","bottle_tag":":all","bottle_checksum":"` + allChecksum + `"}}}`
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	seal := func(t *testing.T, payload string) []byte {
		t.Helper()
		protected := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"PS512","b64":false,"crit":["b64"]}`))
		digest := sha512.Sum512([]byte(protected + "." + payload))
		signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA512, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]any{"payload": payload, "signatures": []map[string]any{{"header": map[string]string{"kid": "homebrew-1"}, "protected": protected, "signature": base64.RawURLEncoding.EncodeToString(signature)}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	session := auth.Session{ID: sid.String(), UserID: owner.String(), Scope: auth.GeneralSession}
	service := NewService(pool)
	for _, tc := range []struct{ name, tag string }{
		{"newer release", ":arm64_tahoe"},
		{"unknown release", ":arm64_fixture_unknown"},
		{"before Apple silicon", ":arm64_catalina"},
		{"other architecture", ":sonoma"},
		{"other platform", ":arm64_linux"},
		{"not a symbol", "arm64_sonoma"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := strings.Replace(payload, fallbackTag, tc.tag, 1)
			if _, err := service.author(ctx, session, brewfile.String(), 1, seal(t, changed), &key.PublicKey); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("signed bottle tag %q: got %v, want %v", tc.tag, err, ErrInvalidContract)
			}
		})
	}
	// Seed the former author's result for these exact inputs. It must stay
	// readable, but must not take the place of newly authored protocol bytes.
	payloadDigest := sha256.Sum256([]byte(payload))
	sourceID, snapshotID := hex.EncodeToString(digest[:]), hex.EncodeToString(payloadDigest[:])
	const legacyGenerator = "control-plane/version-lock-generator/v1"
	legacyID := uuid.NewSHA1(brewfile, []byte(legacyGenerator+":"+sourceID+":"+snapshotID)).String()
	bottle := func(tag, checksum string) []Bottle {
		return []Bottle{{OS: "macos", Architecture: "arm64", Tag: tag, UpstreamSHA256: checksum}}
	}
	legacy, err := service.Generate(ctx, GenerateInput{BrewfileID: brewfile.String(), ActorID: owner.String(), Manifest: Manifest{
		SchemaID: "urn:brewmdm:version-lock-manifest:v1", SchemaVersion: 1, ManifestID: legacyID,
		CreatedAt: "2026-08-24T12:00:00Z", GeneratorVersion: legacyGenerator, BrewfileSourceDigest: sourceID,
		Snapshot: Snapshot{ID: snapshotID, TapCommit: tapCommit}, Platforms: []Platform{{OS: "macos", Architecture: "arm64"}},
		Formulae: []Formula{
			{Identity: "homebrew/core/fixture-all", Version: "3.0", Bottles: bottle("all", allChecksum)},
			{Identity: "homebrew/core/fixture-dependency", Version: "2.0", Bottles: bottle("arm64_sonoma", fallbackChecksum)},
			{Identity: "homebrew/core/fixture-root", Version: "1.0", Bottles: bottle("arm64_sequoia", rootChecksum), Dependencies: []string{"homebrew/core/fixture-all", "homebrew/core/fixture-dependency"}},
		},
	}})
	if err != nil {
		t.Fatalf("seed legacy manifest: %v", err)
	}
	first, err := service.author(ctx, session, brewfile.String(), 1, seal(t, payload), &key.PublicKey)
	if err != nil {
		t.Fatalf("signed Sonoma bottle for Sequoia: %v", err)
	}
	record, err := service.LoadManifest(ctx, first.Digest)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := protocol.DecodeManifestV1(record.Canonical)
	if err != nil {
		t.Fatalf("shared protocol decoder refused authored manifest: %v", err)
	}
	wireDigest := sha256.Sum256(record.Canonical)
	if got := hex.EncodeToString(wireDigest[:]); got != first.Digest || got != record.Digest {
		t.Fatalf("authored digest %s, want protocol document digest %s", first.Digest, got)
	}
	if wire.ManifestID != first.ManifestID || wire.Snapshot.ID != snapshotID || wire.BrewfileSourceDigest != sourceID || len(wire.Formulae) != 3 {
		t.Fatalf("stored manifest=%+v", wire)
	}
	for i, want := range legacy.Manifest.Formulae {
		formula, expected := wire.Formulae[i], want.Bottles[0]
		if formula.Identity != want.Identity || len(formula.Bottles) != 1 || formula.Bottles[0] != (protocol.BottleV1{OS: expected.OS, Architecture: expected.Architecture, Tag: expected.Tag, SHA256: expected.UpstreamSHA256}) {
			t.Errorf("stored formula=%+v, want %s with %+v", formula, want.Identity, expected)
		}
	}
	if first.ManifestID == legacyID {
		t.Fatal("re-authoring the legacy inputs did not create a new manifest id")
	}
	again, err := service.author(ctx, session, brewfile.String(), 1, seal(t, payload), &key.PublicKey)
	if err != nil || again != first {
		t.Fatalf("replay=%+v, first=%+v: %v", again, first, err)
	}
	old, err := service.LoadManifest(ctx, legacy.Digest)
	if err != nil || old.Manifest.ManifestID != legacyID || !bytes.Equal(old.Canonical, legacy.Canonical) {
		t.Fatalf("legacy manifest no longer loads unchanged: %v", err)
	}
	visibility := NewVisibilityService(pool, 10)
	if differences, err := visibility.CompareManifests(ctx, session, legacy.Digest, first.Digest); err != nil || len(differences) != 0 {
		t.Fatalf("comparison across formats = %+v: %v", differences, err)
	}
	visible, err := visibility.Manifests(ctx, session)
	if err != nil || len(visible) != 2 || !slices.Contains(visible, first) {
		t.Fatalf("authored manifest missing from the console read: %+v: %v", visible, err)
	}
	if _, err := service.Author(ctx, session, brewfile.String(), 1, seal(t, payload)); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("unknown signing key admitted: %v", err)
	}
	exec(`UPDATE brewfiles SET source=convert_to('brew "fixture-altered"','UTF8') WHERE id=$1`, brewfile)
	if _, err := service.author(ctx, session, brewfile.String(), 1, seal(t, payload), &key.PublicKey); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale Brewfile admitted: %v", err)
	}
	if _, err := service.author(ctx, session, brewfile.String(), 2, seal(t, payload), &key.PublicKey); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched stored source digest admitted: %v", err)
	}
	var manifests, assignments int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM version_lock_manifests),(SELECT count(*) FROM version_lock_assignments)`).Scan(&manifests, &assignments); err != nil || manifests != 2 || assignments != 0 {
		t.Fatalf("write side effects: manifests=%d assignments=%d err=%v", manifests, assignments, err)
	}
}
