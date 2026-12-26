package versionlock

import (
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
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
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
	const fallbackTag = ":arm64_sonoma"
	const fallbackChecksum = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	payload := `{"formula_tap_git_head":"1111111111111111111111111111111111111111","metadata":{"generated_at":1787572800,"bottle_tag":"arm64_sequoia"},"formulae":{
 "fixture-root":{"stable_version":"1.0","stable_dependencies":["fixture-dependency","fixture-all"],"bottle_checksum":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
 "fixture-dependency":{"stable_version":"2.0","stable_uses_from_macos":[["fixture-system",{":since":":sequoia"}]],"bottle_tag":"` + fallbackTag + `","bottle_checksum":"` + fallbackChecksum + `"},
 "fixture-all":{"stable_version":"3.0","bottle_tag":":all","bottle_checksum":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}}`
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
	first, err := service.author(ctx, session, brewfile.String(), 1, seal(t, payload), &key.PublicKey)
	if err != nil {
		t.Fatalf("signed Sonoma bottle for Sequoia: %v", err)
	}
	again, err := service.author(ctx, session, brewfile.String(), 1, seal(t, payload), &key.PublicKey)
	if err != nil || again != first {
		t.Fatalf("replay=%+v, first=%+v: %v", again, first, err)
	}
	record, err := service.LoadManifest(ctx, first.Digest)
	if err != nil {
		t.Fatal(err)
	}
	manifest := record.Manifest
	payloadDigest := sha256.Sum256([]byte(payload))
	if manifest.ManifestID != first.ManifestID || manifest.Snapshot.ID != hex.EncodeToString(payloadDigest[:]) || manifest.BrewfileSourceDigest != hex.EncodeToString(digest[:]) || len(manifest.Formulae) != 3 {
		t.Fatalf("stored manifest=%+v", manifest)
	}
	for i, want := range []struct{ name, tag, checksum string }{
		{"fixture-all", "all", "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"},
		{"fixture-dependency", "arm64_sonoma", fallbackChecksum},
		{"fixture-root", "arm64_sequoia", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	} {
		formula := manifest.Formulae[i]
		bottle := Bottle{OS: "macos", Architecture: "arm64", Tag: want.tag, UpstreamSHA256: want.checksum}
		if formula.Identity != coreFormulaPrefix+want.name || len(formula.Bottles) != 1 || formula.Bottles[0] != bottle {
			t.Errorf("stored formula=%+v, want %s with %+v", formula, want.name, bottle)
		}
	}
	visible, err := NewVisibilityService(pool, 10).Manifests(ctx, session)
	if err != nil || len(visible) != 1 || visible[0] != first {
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
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM version_lock_manifests),(SELECT count(*) FROM version_lock_assignments)`).Scan(&manifests, &assignments); err != nil || manifests != 1 || assignments != 0 {
		t.Fatalf("write side effects: manifests=%d assignments=%d err=%v", manifests, assignments, err)
	}
}
