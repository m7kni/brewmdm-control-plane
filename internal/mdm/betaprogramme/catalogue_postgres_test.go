package betaprogramme

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestBetaCataloguePostgresPreservesAuthorityAndSealsRotation(t *testing.T) {
	schema, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, schema)
	ctx := t.Context()
	app, owner := h.ApplicationPool(), h.MigrationPool()
	var instance string
	if err = app.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x51}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(app), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	store, err := NewPostgresCatalogue(app, manager)
	if err != nil {
		t.Fatal(err)
	}
	binding := CatalogueBinding{ServerID: "fixture-server", CredentialRevision: uuid.New()}
	source := catalogueSource{ade.CredentialCoordinates{Reference: ade.TokenCustodyReference, Version: binding.CredentialRevision.String()}}
	sealed, err := manager.SealMDMADEToken(ctx, binding.CredentialRevision.String(), []byte("synthetic ADE envelope"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag)
VALUES($1,$2,$3,$4,$5,$6)`, binding.CredentialRevision, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag); err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Exec(ctx, `INSERT INTO mdm_instance_credentials
(credential_kind,secret_reference,secret_version_locator,server_uuid,server_name,expires_at,account_hint)
VALUES ('ade-token',$1,$2,$3,'Fixture server',clock_timestamp()+interval '1 hour','fixture-account')`,
		source.coords.Reference, source.coords.Version, binding.ServerID); err != nil {
		t.Fatal(err)
	}
	refresh := func(status int, document string, want CatalogueState) CatalogueSnapshot {
		t.Helper()
		cfg := ade.ClientConfig{UserAgent: "BrewMDM catalogue fixture", Now: func() time.Time { return catalogueFixtureTime }, Transport: catalogueTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/session":
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"auth_session_token":"synthetic-session"}`))}, nil
			case "/os-beta-enrollment/tokens":
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(document))}, nil
			default:
				return nil, errors.New("unexpected Apple fixture route")
			}
		})}
		outcome, err := RefreshCatalogue(ctx, source, cfg, store)
		if outcome != want || (want == CatalogueFailed && !errors.Is(err, ErrCatalogueLookup)) || (want != CatalogueFailed && err != nil) {
			t.Fatalf("refresh outcome %s, %v; want %s", outcome, err, want)
		}
		snapshot, err := store.Snapshot(ctx, binding)
		if err != nil || snapshot.Outcome != want || snapshot.LastCompletedAt == nil || snapshot.LastAuthoritativeAt == nil {
			t.Fatal("lookup outcome and observation time were not persisted", err)
		}
		projection, err := json.Marshal(snapshot)
		if err != nil || strings.Contains(string(projection), "synthetic-material") {
			t.Fatal("ordinary catalogue projection exposed material")
		}
		return snapshot
	}
	const original = `{"betaEnrollmentTokens":[{"os":"macOS","title":"Pilot","token":"synthetic-material-a"}]}`
	first := refresh(http.StatusOK, original, CatalogueAvailable)
	if len(first.Programmes) != 1 || first.Programmes[0].OS != "macOS" || first.Programmes[0].SeedingPeriod != "Pilot" {
		t.Fatal("scoped programme is missing from the authoritative snapshot")
	}
	id := first.Programmes[0].ID
	if err := app.QueryRow(ctx, `SELECT ciphertext FROM mdm_beta_publication_material WHERE id=$1`, id).Scan(&sealed.Ciphertext); err == nil {
		t.Fatal("application role could read the sealed columns directly")
	}
	foreign := uuid.New()
	if _, err = owner.Exec(ctx, `INSERT INTO mdm_beta_publication_material
(id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag)
VALUES ($1,'replaced-server',$2,'macOS','Pilot',1,1,$3,$4,$5)`, foreign, uuid.New(), make([]byte, 12), []byte{1}, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	same := refresh(http.StatusOK, original, CatalogueAvailable)
	var foreignWithdrawn bool
	if err = owner.QueryRow(ctx, `SELECT withdrawn_at IS NOT NULL FROM mdm_beta_publication_material WHERE id=$1`, foreign).Scan(&foreignWithdrawn); err != nil || !foreignWithdrawn {
		t.Fatal("an authoritative answer for the current token left another server's material active", err)
	}
	if len(same.Programmes) != 1 || same.Programmes[0].ID != id {
		t.Fatal("repeat observation rotated the programme")
	}
	failed := refresh(http.StatusForbidden, `{"error":"ACCESS_DENIED"}`, CatalogueFailed)
	if len(failed.Programmes) != 1 || failed.Programmes[0].ID != id || !failed.LastAuthoritativeAt.Equal(*same.LastAuthoritativeAt) {
		t.Fatal("ordinary denial changed last known availability")
	}
	stale, err := store.BeginBetaRefresh(ctx, binding)
	if err != nil {
		t.Fatal(err)
	}
	rotated := refresh(http.StatusOK, strings.Replace(original, "synthetic-material-a", "synthetic-material-b", 1), CatalogueAvailable)
	if len(rotated.Programmes) != 1 || rotated.Programmes[0].ID == id {
		t.Fatal("rotation must retire the immutable material and create another record")
	}
	if err = store.FinishBetaRefresh(ctx, binding, stale, CatalogueEmpty, func(CatalogueWriter) error {
		t.Error("superseded response reached the material writer")
		return nil
	}); !errors.Is(err, ErrNotCurrent) {
		t.Fatal("superseded response was not refused", err)
	}
	if out := refresh(http.StatusOK, `{"betaEnrollmentTokens":[]}`, CatalogueEmpty); len(out.Programmes) != 0 {
		t.Fatal("authoritative withdrawal remained selectable")
	}
}
