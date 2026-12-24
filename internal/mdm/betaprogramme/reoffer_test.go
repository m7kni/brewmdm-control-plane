package betaprogramme

import (
	"bytes"
	"context"
	"crypto/rand"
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
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The only upstream method this fixture calls. There is no client or transport.
type reofferAssignment struct{ ade.API }

func (reofferAssignment) AssignProfile(_ context.Context, profile string, serials []string) (ade.AssignmentResponse, error) {
	return ade.AssignmentResponse{ProfileUUID: profile, Devices: map[string]string{serials[0]: "SUCCESS"}}, nil
}

// A device bound to a programme follows Apple's rotated material on the next
// authoritative refresh. A failed, withdrawn or ineligible case keeps the
// device on what it already has.
func TestBetaCatalogueRotationReoffersBoundDevices(t *testing.T) {
	schema, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, schema)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	app, owner := h.ApplicationPool(), h.MigrationPool()
	write := func(query string, args ...any) {
		t.Helper()
		if _, e := owner.Exec(ctx, query, args...); e != nil {
			t.Fatalf("seed reoffer fixture: %v", e)
		}
	}
	const (
		server     = "fixture-server" // catalogueSource reports this server
		serial     = "SYNTHETICREOFFER1"
		profile    = "fixture-reoffer-profile"
		period     = "Pilot"
		channel    = "fixture-reoffer-channel"
		identifier = "com.example.private-beta-reoffer"
	)
	var instance string
	if err = app.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x52}, brewcrypto.KeyBytes)})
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
	credential := uuid.New()
	catalogue := CatalogueBinding{ServerID: server, CredentialRevision: credential}
	source := catalogueSource{ade.CredentialCoordinates{Reference: ade.TokenCustodyReference, Version: credential.String()}}
	sealed, err := manager.SealMDMADEToken(ctx, credential.String(), []byte("synthetic ADE envelope"))
	if err != nil {
		t.Fatal(err)
	}
	write(`INSERT INTO mdm_ade_token_custody(custody_id,dek_generation,aad_version,nonce,ciphertext,tag)
VALUES($1,$2,$3,$4,$5,$6)`, credential, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	write(`INSERT INTO mdm_instance_credentials
(credential_kind,secret_reference,secret_version_locator,server_uuid,server_name,expires_at,account_hint)
VALUES ('ade-token',$1,$2,$3,'Fixture server',clock_timestamp()+interval '1 hour','fixture-account')`,
		ade.TokenCustodyReference, credential.String(), server)

	refresh := func(status int, document string, want CatalogueState) {
		t.Helper()
		cfg := ade.ClientConfig{UserAgent: "BrewMDM reoffer fixture", Now: func() time.Time { return catalogueFixtureTime }, Transport: catalogueTransport(func(r *http.Request) (*http.Response, error) {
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
	}
	programme := func(token string) string {
		return `{"betaEnrollmentTokens":[{"os":"macOS","title":"Pilot","token":"` + token + `"}]}`
	}
	currentMaterial := func() uuid.UUID {
		t.Helper()
		snapshot, e := store.Snapshot(ctx, catalogue)
		if e != nil || len(snapshot.Programmes) != 1 {
			t.Fatalf("current programme: %+v, %v", snapshot, e)
		}
		return snapshot.Programmes[0].ID
	}

	refresh(http.StatusOK, programme("synthetic-material-a"), CatalogueAvailable)
	first := currentMaterial()
	choice, enrolment, generation := uuid.New(), uuid.New(), uuid.New()
	write(`INSERT INTO mdm_beta_publication_choices
(id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period)
VALUES($1,$2,$3,$4,$5,'macOS',$6)`, choice, server, credential, serial, profile, period)
	write(`INSERT INTO mdm_devices(device_channel_id,serial_number,operating_system,os_version,authentication_generation)
VALUES($1,$2,'macOS','27.0',$3)`, channel, serial, generation)
	write(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,token_update_tally,enabled,checked_out,supervised,ade)
VALUES($1,$2,$2,'device','com.example.mdm.topic','fixture-push-magic','aabbccdd',1,true,false,true,true)`, enrolment, channel)

	syncBinding := adesync.Binding{ServerID: server, CredentialVersion: credential.String()}
	post, err := adesync.NewPostgresStore(app)
	if err != nil {
		t.Fatal(err)
	}
	if err = post.PutDefinedProfile(ctx, syncBinding, profile, adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Fixture reoffer profile"}); err != nil {
		t.Fatal(err)
	}
	macFamily := "Mac"
	sync := func(reset bool, status ade.ProfileStatus) {
		t.Helper()
		tx, e := post.BeginSync(ctx, syncBinding)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Close(ctx)
		if reset {
			if e = tx.Reset(ctx); e != nil {
				t.Fatal(e)
			}
		}
		now := time.Now().UTC()
		profileID := profile
		if e = tx.Apply(ctx, []ade.Device{{SerialNumber: serial, ProfileUUID: &profileID, ProfileStatus: &status, DeviceFamily: &macFamily}}, now); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(ctx, adesync.Cursor{Value: "fixture-reoffer-cursor", ObservedAt: now}); e != nil {
			t.Fatal(e)
		}
	}
	sync(true, "assigned")
	service, err := adesync.New(reofferAssignment{}, post, syncBinding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Assign(ctx, profile, []string{serial}); err != nil {
		t.Fatal(err)
	}
	sync(false, "pushed")
	bound, err := OfferRevision(ctx, app, RevisionOffer{
		Candidate:                Candidate{ServerID: server, CredentialVersion: credential, ChoiceID: choice, MaterialID: first},
		EnrolmentID:              enrolment,
		AuthenticationGeneration: generation,
		DeclarationIdentifier:    identifier,
	})
	if err != nil {
		t.Fatalf("initial offer: %v", err)
	}
	// What the device would be served now: the declaration's current revision
	// and the material its binding names for this authentication generation.
	served := func() (revision, material uuid.UUID) {
		t.Helper()
		if e := owner.QueryRow(ctx, `SELECT d.current_revision_id, b.material_id
FROM mdm_declarations d
JOIN mdm_declaration_assignments a ON a.declaration_id=d.id AND a.enrolment_id=$2
LEFT JOIN mdm_beta_revision_bindings b ON b.revision_id=d.current_revision_id AND b.declaration_id=d.id
 AND b.enrolment_id=$2 AND b.authentication_generation=$3
WHERE d.identifier=$1`, identifier, enrolment, generation).Scan(&revision, &material); e != nil {
			t.Fatalf("read served revision: %v", e)
		}
		return revision, material
	}
	if revision, material := served(); revision != bound.RevisionID || material != first {
		t.Fatal("initial offer is not the served revision")
	}

	refresh(http.StatusOK, programme("synthetic-material-b"), CatalogueAvailable)
	second := currentMaterial()
	rotatedRevision, material := served()
	if second == first || rotatedRevision == bound.RevisionID || material != second {
		t.Fatal("rotation left the bound device on withdrawn programme material")
	}

	t.Run("repeat-observation-keeps-the-revision", func(t *testing.T) {
		refresh(http.StatusOK, programme("synthetic-material-b"), CatalogueAvailable)
		if revision, material := served(); revision != rotatedRevision || material != second {
			t.Fatal("an unchanged programme produced another revision")
		}
	})
	t.Run("failed-upstream-keeps-the-revision", func(t *testing.T) {
		refresh(http.StatusServiceUnavailable, `{"error":"synthetic-material-echo"}`, CatalogueFailed)
		if revision, material := served(); revision != rotatedRevision || material != second {
			t.Fatal("a failed lookup changed the bound revision")
		}
	})
	t.Run("ineligible-target-is-not-reoffered", func(t *testing.T) {
		sync(false, "removed")
		refresh(http.StatusOK, programme("synthetic-material-c"), CatalogueAvailable)
		if revision, material := served(); revision != rotatedRevision || material != second {
			t.Fatal("a device without a current ADE assignment was reoffered")
		}
	})
	t.Run("withdrawn-programme-offers-nothing", func(t *testing.T) {
		refresh(http.StatusOK, `{"betaEnrollmentTokens":[]}`, CatalogueEmpty)
		if revision, _ := served(); revision != rotatedRevision {
			t.Fatal("a withdrawn programme produced another revision")
		}
	})
}
