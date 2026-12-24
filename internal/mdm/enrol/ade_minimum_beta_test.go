package enrol

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

type adeBetaMinimumAssignment struct{ ade.API }

func (adeBetaMinimumAssignment) AssignProfile(_ context.Context, profile string, serials []string) (ade.AssignmentResponse, error) {
	return ade.AssignmentResponse{ProfileUUID: profile, Devices: map[string]string{serials[0]: "SUCCESS"}}, nil
}

const adeBetaProfile, adeBetaPeriod, adeBetaMarker = "SYNTHETIC-MINIMUM-MACOS", "Fixture Pilot", "SYNTHETIC-ADE-BETA-PROGRAMME"

type adeBetaFixture struct {
	g                *ADEMinimumOS
	binding          adesync.Binding
	revision         uuid.UUID
	choice, material uuid.UUID
}

// seedADEBetaRequire assigns the fixture Mac to the ADE profile and stores one
// active require choice with the given minimum (nil for none) and its sealed
// programme material, under an ordinary floor of 27.0.
func seedADEBetaRequire(t *testing.T, f adeMinimumFixture, version, build any) adeBetaFixture {
	t.Helper()
	ctx := f.ctx
	const profile, period, marker = adeBetaProfile, adeBetaPeriod, adeBetaMarker
	g, err := NewADEMinimumOS(f.pool, f.prep, f.verifier, "27.0")
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := f.prep.Prepare(ctx)
	if err != nil {
		t.Fatal(err)
	}
	facts := prepared.Facts()
	prepared.Close()
	revision := uuid.MustParse(facts.Version)
	binding := adesync.Binding{ServerID: facts.ServerID, CredentialVersion: facts.Version}
	syncStore, err := adesync.NewPostgresStore(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	assigner, err := adesync.New(adeBetaMinimumAssignment{}, syncStore, binding, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = assigner.Assign(ctx, profile, []string{adeMinimumMacSerial}); err != nil {
		t.Fatal(err)
	}
	readback, err := syncStore.BeginSync(ctx, binding)
	if err != nil {
		t.Fatal(err)
	}
	defer readback.Close(ctx)
	status := ade.ProfileStatus("pushed")
	profileID := profile
	now := time.Now().UTC()
	if err = readback.Apply(ctx, []ade.Device{{SerialNumber: adeMinimumMacSerial, ProfileUUID: &profileID, ProfileStatus: &status}}, now); err != nil {
		t.Fatal(err)
	}
	if err = readback.Commit(ctx, adesync.Cursor{Value: "minimum-beta-readback", ObservedAt: now}); err != nil {
		t.Fatal(err)
	}
	readback.Close(ctx)

	choice, material := uuid.New(), uuid.New()
	if err = pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
		sealed, err := f.manager.SealMDMBetaProgrammeInTx(ctx, tx, material.String(), []byte(marker))
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_beta_publication_choices
 (id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period,policy_mode,minimum_os_version,minimum_build_version)
 VALUES($1,$2,$3,$4,$5,'macOS',$6,'require',$7,$8)`, choice, binding.ServerID, revision, adeMinimumMacSerial, profile, period, version, build); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO mdm_beta_publication_material
 (id,server_id,credential_revision,operating_system,seeding_period,dek_generation,aad_version,nonce,ciphertext,tag)
 VALUES($1,$2,$3,'macOS',$4,$5,$6,$7,$8,$9)`, material, binding.ServerID, revision, period,
			sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
		return err
	}); err != nil {
		t.Fatal("cannot seed ADE beta fixture")
	}
	return adeBetaFixture{g: g, binding: binding, revision: revision, choice: choice, material: material}
}

func TestADEMinimumBetaRequiresExplicitApplicableInstallation(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	ctx := f.ctx
	const period, marker = adeBetaPeriod, adeBetaMarker
	fx := seedADEBetaRequire(t, f, nil, nil)
	g, binding, revision, choice, material := fx.g, fx.binding, fx.revision, fx.choice, fx.material
	var err error

	capable := macObservation("27.0", ptr(true), ptr("J274AP"))
	if w, admitted := serveADEMinimum(t, g, capable); !admitted || w.Body.Len() != 0 {
		t.Fatal("requiring enrolment alone selected a seed update")
	}
	g.WithBetaMinimum(func(_ context.Context, _ pgx.Tx, b betaprogramme.CatalogueBinding, serial, deviceID string) (*ADEBetaMinimumChoice, error) {
		if b.ServerID != binding.ServerID || b.CredentialRevision != revision || serial != adeMinimumMacSerial || deviceID != "J274AP" {
			return nil, nil
		}
		return &ADEBetaMinimumChoice{ChoiceID: choice, OS: "macOS", Version: "28.0", Build: "27A301a"}, nil
	}, f.manager)
	w, admitted := serveADEMinimum(t, g, capable)
	var required schema.ErrorSoftwareupdateRequired
	if admitted || w.Code != http.StatusForbidden || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &required) != nil ||
		required.Code != SoftwareUpdateRequiredCode || required.Details.OSVersion != "28.0" || text(required.Details.BuildVersion) != "27A301a" || required.Details.RequireBetaProgram == nil ||
		required.Details.RequireBetaProgram.Description != period || required.Details.RequireBetaProgram.Token != marker {
		t.Fatalf("explicit eligible ADE choice did not produce the private update response (HTTP %d)", w.Code)
	}
	for _, observation := range []adeMinimumObservation{
		macObservation("27.0", ptr(false), ptr("J274AP")),
		macObservation("27.0", ptr(true), ptr("J132AP")),
		macObservation("28.0", ptr(true), ptr("J274AP")),
	} {
		if w, admitted := serveADEMinimum(t, g, observation); !admitted || w.Body.Len() != 0 {
			t.Fatal("unsupported or satisfied requirement served an update")
		}
	}
	if _, err = f.pool.Exec(ctx, `UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp() WHERE id=$1`, material); err != nil {
		t.Fatal(err)
	}
	if w, admitted := serveADEMinimum(t, g, capable); admitted || w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 {
		t.Fatal("withdrawn material produced an update or admission past the selected minimum")
	}
	if slots := adeMinimumSlots(ctx, t, f.pool); len(slots) != 0 {
		t.Fatal("private beta policy wrote the ordinary refusal view")
	}
}

type failingBetaOpener struct{}

func (failingBetaOpener) OpenMDMBetaProgrammeInTx(context.Context, pgx.Tx, string, brewcrypto.SealedMDMBetaProgramme) ([]byte, error) {
	return nil, errors.New("synthetic opener failure")
}

// #4124 AC3: the serving source returns the 403 only for an explicit, eligible,
// active Mac require choice whose stored minimum is above the ordinary floor.
func TestADEMinimumBetaStoredMinimumServesOnlyExplicitActiveChoice(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	ctx := f.ctx
	fx := seedADEBetaRequire(t, f, "28.0", "27A301a")
	g := fx.g.WithBetaMinimum(StoredADEBetaMinimum, f.manager)
	capable := macObservation("27.0", ptr(true), ptr("J274AP"))
	noBeta := func(name string, g *ADEMinimumOS, o adeMinimumObservation, wantStatus int) {
		t.Helper()
		w, admitted := serveADEMinimum(t, g, o)
		if wantStatus == 0 && (!admitted || w.Body.Len() != 0) {
			t.Fatalf("%s: want ordinary admission, got HTTP %d", name, w.Code)
		}
		if wantStatus != 0 && (admitted || w.Code != wantStatus || w.Body.Len() != 0) {
			t.Fatalf("%s: want HTTP %d with no beta body, got HTTP %d", name, wantStatus, w.Code)
		}
	}
	w, admitted := serveADEMinimum(t, g, capable)
	var required schema.ErrorSoftwareupdateRequired
	if admitted || w.Code != http.StatusForbidden || json.Unmarshal(w.Body.Bytes(), &required) != nil ||
		required.Details.OSVersion != "28.0" || text(required.Details.BuildVersion) != "27A301a" || required.Details.RequireBetaProgram == nil ||
		required.Details.RequireBetaProgram.Description != adeBetaPeriod || required.Details.RequireBetaProgram.Token != adeBetaMarker {
		t.Fatalf("stored explicit minimum did not produce the private update response (HTTP %d)", w.Code)
	}
	noBeta("met", g, macObservation("28.0", ptr(true), ptr("J274AP")), 0)
	noBeta("cannot request update", g, macObservation("27.0", ptr(false), ptr("J274AP")), 0)
	noBeta("no update device ID", g, macObservation("27.0", ptr(true), nil), 0)
	failing, err := NewADEMinimumOS(f.pool, f.prep, f.verifier, "27.0")
	if err != nil {
		t.Fatal(err)
	}
	noBeta("upstream failure", failing.WithBetaMinimum(StoredADEBetaMinimum, failingBetaOpener{}), capable, http.StatusServiceUnavailable)

	// Each change below replaces the active choice, as the writer does.
	replace := func(revision uuid.UUID, version, build any) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, `UPDATE mdm_beta_publication_choices SET active=false WHERE serial_number=$1 AND active`, adeMinimumMacSerial); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `INSERT INTO mdm_beta_publication_choices
 (id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period,policy_mode,minimum_os_version,minimum_build_version)
 VALUES($1,$2,$3,$4,$5,'macOS',$6,'require',$7,$8)`, uuid.New(), fx.binding.ServerID, revision, adeMinimumMacSerial, adeBetaProfile, adeBetaPeriod, version, build); err != nil {
			t.Fatal(err)
		}
	}
	replace(fx.revision, nil, nil)
	noBeta("missing minimum", g, capable, 0)
	replace(uuid.New(), "28.0", "27A301a")
	noBeta("rotated credential", g, capable, 0)
	replace(fx.revision, "27.0", "26A100")
	noBeta("minimum not above floor", g, capable, 0)
	if _, err := f.pool.Exec(ctx, `UPDATE mdm_beta_publication_choices SET active=false WHERE serial_number=$1 AND active`, adeMinimumMacSerial); err != nil {
		t.Fatal(err)
	}
	noBeta("withdrawn choice", g, capable, 0)
	replace(fx.revision, "28.0", "27A301a")
	if w, admitted := serveADEMinimum(t, g, capable); admitted || w.Code != http.StatusForbidden {
		t.Fatalf("restored choice did not require the beta (HTTP %d)", w.Code)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE mdm_beta_publication_material SET withdrawn_at=clock_timestamp() WHERE id=$1`, fx.material); err != nil {
		t.Fatal(err)
	}
	noBeta("withdrawn programme", g, capable, http.StatusServiceUnavailable)
}

// #4124: an Owner can save the minimum for an ADE-assigned Mac that
// has not enrolled yet, which is the Setup Assistant case the minimum serves.
func TestADEMinimumBetaChoiceSavedBeforeEnrolment(t *testing.T) {
	t.Parallel()
	f := newADEMinimumFixture(t)
	ctx := f.ctx
	fx := seedADEBetaRequire(t, f, nil, nil)
	// The application role inserts the attempt and then records its outcome,
	// as the catalogue refresh does.
	if _, err := f.pool.Exec(ctx, `INSERT INTO mdm_beta_catalogue_refresh_state(server_id,credential_revision,attempt) VALUES ($1,$2,1)`, fx.binding.ServerID, fx.revision); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE mdm_beta_catalogue_refresh_state SET last_completed_at=clock_timestamp(),last_authoritative_at=clock_timestamp(),outcome='available' WHERE server_id=$1`, fx.binding.ServerID); err != nil {
		t.Fatal(err)
	}
	save := func(input declarative.BetaChoice) (uuid.UUID, error) {
		var choice uuid.UUID
		err := pgx.BeginFunc(ctx, f.pool, func(tx pgx.Tx) error {
			var err error
			choice, err = declarative.SetBetaChoiceTx(ctx, tx, input)
			return err
		})
		return choice, err
	}
	base := declarative.BetaChoice{Serial: adeMinimumMacSerial, OS: "macOS", Mode: betaprogramme.Require, Programme: adeBetaPeriod}
	if _, err := save(base); !errors.Is(err, betaprogramme.ErrPolicyIneligible) {
		t.Fatalf("require without a minimum before enrolment = %v, want ineligible", err)
	}
	offer := base
	offer.Mode, offer.MinimumOSVersion, offer.MinimumBuildVersion = betaprogramme.Offer, "28.0", "27A301a"
	if _, err := save(offer); !errors.Is(err, betaprogramme.ErrPolicyIneligible) {
		t.Fatalf("offer with a minimum = %v, want ineligible", err)
	}
	withMinimum := base
	withMinimum.MinimumOSVersion, withMinimum.MinimumBuildVersion = "28.0", "27A301a"
	saved, err := save(withMinimum)
	if err != nil || saved == uuid.Nil || saved == fx.choice {
		t.Fatalf("save before enrolment = %v", err)
	}
	var active int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_beta_publication_choices WHERE serial_number=$1 AND active`, adeMinimumMacSerial).Scan(&active); err != nil || active != 1 {
		t.Fatalf("active choices = %d (%v), want the replacement only", active, err)
	}
	g := fx.g.WithBetaMinimum(StoredADEBetaMinimum, f.manager)
	capable := macObservation("27.0", ptr(true), ptr("J274AP"))
	w, admitted := serveADEMinimum(t, g, capable)
	var required schema.ErrorSoftwareupdateRequired
	if admitted || w.Code != http.StatusForbidden || json.Unmarshal(w.Body.Bytes(), &required) != nil ||
		required.Details.OSVersion != "28.0" || text(required.Details.BuildVersion) != "27A301a" {
		t.Fatalf("saved minimum was not served (HTTP %d)", w.Code)
	}
	cleared, err := save(declarative.BetaChoice{Serial: adeMinimumMacSerial, OS: "macOS", Mode: "none"})
	if err != nil || cleared != saved {
		t.Fatalf("withdraw before enrolment = %v", err)
	}
	if w, admitted := serveADEMinimum(t, g, capable); !admitted || w.Body.Len() != 0 {
		t.Fatalf("withdrawn choice still served a beta (HTTP %d)", w.Code)
	}
}
