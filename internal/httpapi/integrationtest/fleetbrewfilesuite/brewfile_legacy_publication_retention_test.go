package fleetbrewfilesuite

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestBrewfileLegacyPublicationRetainsAdoptedNullModeAfterDraftChanges(t *testing.T) {
	t.Parallel()
	x := newLegacyPublicationHTTPFixture(t)
	a := x.legacy("Publishing A", nil, 0)
	if _, err := x.f.h.MigrationPool().Exec(x.f.ctx, `UPDATE brewfile_policy_contributions SET authoritative=false WHERE brewfile_id=$1`, a.ID); err != nil {
		t.Fatal(err)
	}
	b := x.legacy("Retained B", nil, 1)
	revise := func(set brewfile.Set, source string, mode bool) {
		t.Helper()
		if err := store.WithTx(x.f.ctx, x.f.h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := x.service.UpdateTx(x.f.ctx, tx, uuid.MustParse(x.f.owner.UserID), uuid.MustParse(set.ID), brewfile.CreateInput{Name: set.Name, Source: source, Authoritative: mode})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	revise(b, "brew \"git\"\n", true)
	response := x.call(http.MethodPost, legacyAdoptionPath(b.ID), legacyAdoptionBody(x.review(b.ID)))
	if response.Code != 201 {
		t.Fatalf("adopt B=%d %s", response.Code, response.Body.String())
	}
	revise(b, "brew \"curl\"\n", false) // unpublished; neither source nor mode is authority
	revise(a, "brew \"wget\"\n", false)
	response = x.call(http.MethodPost, "/api/v1/brewfiles/"+a.ID+"/activate", `{"expectedRevision":2}`)
	if response.Code != 200 {
		t.Fatalf("publish A=%d %s", response.Code, response.Body.String())
	}
	assertPolicy := func(revision int, want []string) {
		t.Helper()
		var raw []byte
		if err := x.f.h.ApplicationPool().QueryRow(x.f.ctx, `SELECT canonical_payload FROM policy_baselines WHERE revision=$1`, revision).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var payload protocol.EffectivePolicyPayloadV2
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(payload.Formulae.Required) != fmt.Sprint(want) || payload.Formulae.Admission != protocol.EffectivePolicyAdmissionV2Allowlist {
			t.Fatalf("revision %d required=%v admission=%s", revision, payload.Formulae.Required, payload.Formulae.Admission)
		}
	}
	assertPolicy(3, []string{"homebrew/core/git", "homebrew/core/wget"})
	var mode *bool
	if err := x.f.h.ApplicationPool().QueryRow(x.f.ctx, `SELECT authoritative FROM brewfile_policy_contributions WHERE brewfile_id=$1`, b.ID).Scan(&mode); err != nil || mode != nil {
		t.Fatalf("retained historical NULL=%v err=%v", mode, err)
	}
	// A real new B publication consumes its own NULL-mode adoption fallback and
	// records truthful new publication custody; its prospective git can now drop.
	revise(b, "brew \"wget\"\n", true)
	response = x.call(http.MethodPost, "/api/v1/brewfiles/"+b.ID+"/activate", `{"expectedRevision":3}`)
	if response.Code != 200 {
		t.Fatalf("publish B=%d %s", response.Code, response.Body.String())
	}
	assertPolicy(4, []string{"homebrew/core/wget"})
	var qualified bool
	if err := x.f.h.ApplicationPool().QueryRow(x.f.ctx, `SELECT c.authoritative AND c.policy_revision=4 AND c.configuration_revision=b.configuration_revision AND c.source=b.source FROM brewfile_policy_contributions c JOIN brewfiles b ON b.id=c.brewfile_id WHERE b.id=$1`, b.ID).Scan(&qualified); err != nil || !qualified {
		t.Fatalf("new B publication qualified=%v err=%v", qualified, err)
	}
}
