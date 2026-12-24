package enrol

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ADEBetaMinimumChoice is a separately authorised installation, not a beta
// enrolment choice or permission to derive a version from a programme title.
type ADEBetaMinimumChoice struct {
	ChoiceID uuid.UUID
	OS       string
	Version  string
	Build    string
}

// ADEBetaMinimumSource reads an explicit installation choice for the signed
// software update device ID. No choice is (nil, nil). It must not call Apple or
// open material, and reads the policy in the caller's transaction. The
// administrator states the build; the device's seeding service checks it.
type ADEBetaMinimumSource func(ctx context.Context, tx pgx.Tx, binding betaprogramme.CatalogueBinding, serial, softwareUpdateDeviceID string) (*ADEBetaMinimumChoice, error)

type adeBetaMinimum struct {
	source ADEBetaMinimumSource
	opener betaprogramme.MaterialOpener
}

// WithBetaMinimum adds the explicit seed installation reader to MachineInfo
// POSTs only. Without a source, the ordinary floor is the sole update rule.
func (g *ADEMinimumOS) WithBetaMinimum(source ADEBetaMinimumSource, opener betaprogramme.MaterialOpener) *ADEMinimumOS {
	g.beta = adeBetaMinimum{source: source, opener: opener}
	return g
}

var errADEBetaMinimumUnavailable = errors.New("ADE beta minimum unavailable")

// StoredADEBetaMinimum is the serving source: the active Mac require choice for
// this server, credential revision and serial, when an Owner stored an explicit
// minimum with it. A choice without a minimum, a retired choice and a choice
// listed under another credential revision are no choice.
func StoredADEBetaMinimum(ctx context.Context, tx pgx.Tx, binding betaprogramme.CatalogueBinding, serial, _ string) (*ADEBetaMinimumChoice, error) {
	var choice ADEBetaMinimumChoice
	err := tx.QueryRow(ctx, `SELECT id, operating_system, minimum_os_version, minimum_build_version
FROM mdm_beta_publication_choices
WHERE server_id=$1 AND credential_revision=$2 AND serial_number=$3 AND active
  AND policy_mode='require' AND operating_system='macOS' AND minimum_os_version IS NOT NULL`,
		binding.ServerID, binding.CredentialRevision, serial).Scan(&choice.ChoiceID, &choice.OS, &choice.Version, &choice.Build)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &choice, nil
}

func (g *ADEMinimumOS) betaMinimumBody(ctx context.Context, o adeMinimumObservation) ([]byte, error) {
	if g.beta.source == nil || o.serial == "" || !o.canRequest.Present || !o.canRequest.Value || !o.deviceID.Present || o.deviceID.Value == "" || !updateenforcement.ValidVersion(o.osVersion) {
		return nil, nil
	}
	// The stored choice is scoped to Mac ADE. This does not change iPhone or
	// iPad floor behaviour; Apple wire support alone does not add a choice.
	family, model, _, known := platform.ClassifyProduct(o.product, "")
	if !known || family != platform.MacOS {
		return nil, nil
	}
	target := schema.Target{OS: "macOS", OSVersion: o.osVersion, Platform: family, ModelFamily: model, Enrollment: "supervised", Channel: "device", Scope: "system", SupervisionKnown: true, Supervised: true, ADE: true}
	if schema.ValidateKey(schema.FamilyError, "softwareupdate.required", "details.RequireBetaProgram", target) != nil {
		return nil, nil
	}
	if g.beta.opener == nil {
		return nil, errADEBetaMinimumUnavailable
	}
	ordinaryFloor, err := g.currentMinimum(ctx)
	if err != nil {
		return nil, err
	}
	prepared, err := g.preparation.Prepare(ctx)
	if err != nil {
		return nil, errADEBetaMinimumUnavailable
	}
	defer prepared.Close()
	facts := prepared.Facts()
	revision, err := canonicalid.Read(facts.Version)
	if err != nil || !ade.ValidServerIdentifier(facts.ServerID) {
		return nil, errADEBetaMinimumUnavailable
	}
	b := betaprogramme.CatalogueBinding{ServerID: facts.ServerID, CredentialRevision: revision}
	var body []byte
	err = store.WithTx(ctx, g.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := adesync.HoldBridgeAssignmentFence(ctx, tx, b.ServerID); err != nil {
			return err
		}
		if err := prepared.CompareResources(ctx, tx); err != nil {
			return err
		}
		choice, err := g.beta.source(ctx, tx, b, o.serial, o.deviceID.Value)
		if err != nil || choice == nil {
			return err
		}
		order, err := updateenforcement.CompareVersions(choice.Version, ordinaryFloor)
		if err != nil || choice.ChoiceID == uuid.Nil || choice.OS != target.OS || !updateenforcement.ValidBuild(choice.Build) {
			return errADEBetaMinimumUnavailable
		}
		// A stored minimum the ordinary floor has since reached or passed adds
		// nothing: the ordinary floor decides, with no beta requirement.
		if order <= 0 {
			return nil
		}
		if !betaprogramme.ADEBetaMinimumEligible(target, betaprogramme.Require, true, choice.Version, choice.Build) {
			return nil
		}
		var material uuid.UUID
		var profile, period string
		err = tx.QueryRow(ctx, `SELECT m.id, c.profile_uuid, c.seeding_period
FROM mdm_beta_publication_choices c
JOIN mdm_beta_publication_material m USING (server_id, credential_revision, operating_system, seeding_period)
JOIN mdm_ade_profiles p ON p.server_id=c.server_id AND p.profile_uuid=c.profile_uuid AND p.platform='macos'
WHERE c.server_id=$1 AND c.credential_revision=$2 AND c.id=$3 AND c.serial_number=$4
  AND c.active AND c.policy_mode='require' AND c.operating_system=$5 AND m.withdrawn_at IS NULL
FOR SHARE OF c`, b.ServerID, revision, choice.ChoiceID, o.serial, target.OS).Scan(&material, &profile, &period)
		if err != nil {
			return err
		}
		if _, err := adesync.ReadBridgeAssignmentHeld(ctx, tx, adesync.Binding{ServerID: b.ServerID, CredentialVersion: facts.Version}, o.serial, profile); err != nil {
			return err
		}
		return betaprogramme.WithCurrentMaterial(ctx, tx, g.beta.opener, b, material, func(token []byte) error {
			required, err := betaprogramme.ADEBetaRequirement(target, betaprogramme.Require, true, choice.Version, choice.Build, ade.BetaProgrammeScope{OS: target.OS, SeedingPeriod: period}, token)
			if err != nil {
				return err
			}
			body, err = json.Marshal(required)
			return err
		})
	})
	if err != nil {
		clear(body)
		return nil, errADEBetaMinimumUnavailable
	}
	return body, nil
}
