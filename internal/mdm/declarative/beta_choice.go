package declarative

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/betaprogramme"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// BetaChoice names a catalogue entry, never an Apple credential. A Mac require
// choice may also carry an administrator-stated minimum OS version and build,
// which ADE enrolment asks the device to install first. Without one, requiring a
// programme installs nothing. Both minimum fields are set together or not at all.
type BetaChoice struct {
	Serial, OS, Programme                 string
	Mode                                  betaprogramme.PolicyMode
	MinimumOSVersion, MinimumBuildVersion string
}

func (input BetaChoice) validMinimum() bool {
	if input.MinimumOSVersion == "" && input.MinimumBuildVersion == "" {
		return true
	}
	return input.Mode == betaprogramme.Require && input.OS == "macOS" &&
		updateenforcement.ValidVersion(input.MinimumOSVersion) && updateenforcement.ValidBuild(input.MinimumBuildVersion)
}

// SetBetaChoiceTx replaces a single device's choice under the caller's Owner
// authority. The caller appends the audit fact in this same transaction.
func SetBetaChoiceTx(ctx context.Context, tx pgx.Tx, input BetaChoice) (uuid.UUID, error) {
	private := input.Mode == betaprogramme.Offer || input.Mode == betaprogramme.Require
	if input.Serial == "" || strings.TrimSpace(input.Serial) != input.Serial || (input.OS != "macOS" && input.OS != "iOS") || (!private && input.Mode != "none" && input.Mode != betaprogramme.Disallow) || private != (input.Programme != "") || !input.validMinimum() {
		return uuid.Nil, betaprogramme.ErrPolicyIneligible
	}
	var connection betaprogramme.CatalogueBinding
	if private {
		var err error
		connection, err = holdBetaDeliveryFence(ctx, tx)
		if err != nil {
			return uuid.Nil, betaprogramme.ErrProgrammeUnavailable
		}
	}
	// Do not guess between two channels claiming the same serial.
	const find = `SELECT e.id,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 JOIN mdm_enrolment_declarative_state state ON state.enrolment_id=e.id
 WHERE d.serial_number=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 AND d.authentication_generation IS NOT NULL AND d.operating_system=$2`
	lookup := func() (uuid.UUID, uuid.UUID, error) {
		rows, err := tx.Query(ctx, find, input.Serial, input.OS)
		if err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		var id, generation uuid.UUID
		_, err = pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (bool, error) { return true, row.Scan(&id, &generation) })
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			err = errBetaChoiceNotEnrolled
		case errors.Is(err, pgx.ErrTooManyRows):
			err = betaprogramme.ErrPolicyIneligible
		}
		return id, generation, err
	}
	id, gen, err := lookup()
	if errors.Is(err, errBetaChoiceNotEnrolled) {
		return setADEOnlyChoiceTx(ctx, tx, input, connection, private)
	}
	if err != nil {
		return uuid.Nil, err
	}
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}}); err != nil {
		return uuid.Nil, err
	}
	if current, generation, err := lookup(); err != nil || id != current || gen != generation {
		return uuid.Nil, betaprogramme.ErrPolicyIneligible
	}
	q := mdmdb.New(tx)
	if input.Mode != "none" {
		basis, err := readEligibility(ctx, q, pgconv.ZeroToNullUUID(id))
		if err != nil || basis.target.OS != input.OS || !basis.permitsBeta(input.Mode) {
			return uuid.Nil, betaprogramme.ErrPolicyIneligible
		}
	}
	if private {
		if err := betaprogramme.HoldCurrentConnection(ctx, tx, connection); err != nil {
			return uuid.Nil, err
		}
	}
	// A choice saved before this Mac enrolled has no declaration, so the
	// assignment test below cannot retire it. Retiring locks the choice row, so
	// it follows the credential row, as Setup Assistant takes them.
	adeOnly, err := retireADEOnlyChoices(ctx, tx, input.Serial, input.OS)
	if err != nil {
		return uuid.Nil, err
	}
	var choice uuid.UUID
	// A serial alone is not authority to retire an unrelated server's
	// choice, or an ADE-only choice without a device assignment.
	err = tx.QueryRow(ctx, `UPDATE mdm_beta_publication_choices c SET active=false
 WHERE c.serial_number=$1 AND c.active AND c.operating_system=$2
 AND EXISTS (SELECT 1 FROM mdm_declaration_assignments a JOIN mdm_declarations decl ON decl.id=a.declaration_id
  WHERE a.enrolment_id=$3 AND (decl.identifier=$4 || c.id::text OR EXISTS (
   SELECT 1 FROM mdm_beta_revision_bindings b WHERE b.choice_id=c.id AND b.enrolment_id=a.enrolment_id
   AND b.revision_id=decl.current_revision_id))) RETURNING c.id`, input.Serial, input.OS, id, betaPrefix).Scan(&choice)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, err
	}
	if choice != uuid.Nil {
		if _, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments a USING mdm_declarations decl
 WHERE a.enrolment_id=$1 AND decl.id=a.declaration_id AND decl.declaration_type=$2
 AND (decl.identifier=$3 OR EXISTS (SELECT 1 FROM mdm_beta_revision_bindings b
 WHERE b.revision_id=decl.current_revision_id AND b.enrolment_id=a.enrolment_id AND b.choice_id=$4))`, id, betaProgrammeDeclarationType, betaPrefix+choice.String(), choice); err != nil {
			return uuid.Nil, err
		}
	}
	if choice == uuid.Nil && len(adeOnly) != 0 {
		choice = adeOnly[0]
	}
	switch input.Mode {
	case "none":
		if choice == uuid.Nil {
			return uuid.Nil, betaprogramme.ErrPolicyIneligible
		}
	case betaprogramme.Disallow:
		choice = uuid.New()
		err = insertDisallow(ctx, tx, input, id, choice)
	default:
		choice = uuid.New()
		err = insertPrivateChoice(ctx, tx, input, id, gen, choice, connection)
	}
	if err != nil {
		return uuid.Nil, err
	}
	if err := recomputeManifest(ctx, q, pgconv.ZeroToNullUUID(id), true); err != nil {
		return uuid.Nil, err
	}
	if input.Mode != "none" {
		row, err := storedAssignedRow(ctx, q, pgconv.ZeroToNullUUID(id), betaPrefix+choice.String())
		if err != nil {
			return uuid.Nil, err
		}
		listed, err := storedManifestLists(ctx, q, pgconv.ZeroToNullUUID(id), row.GetMDMDeclarativeManifestRow)
		if err != nil {
			return uuid.Nil, err
		}
		if !listed {
			return uuid.Nil, betaprogramme.ErrPolicyIneligible
		}
	}
	return choice, queueManifestSync(ctx, q, pgconv.ZeroToNullUUID(id), true)
}

var errBetaChoiceNotEnrolled = errors.New("no current declarative enrolment for the serial")

// retireADEOnlyChoices retires active choices that were saved for an ADE
// serial before it enrolled: they carry no declaration or revision binding. The
// Mac's own ADE record on the choice's server ties the choice to this serial.
func retireADEOnlyChoices(ctx context.Context, tx pgx.Tx, serial, os string) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `UPDATE mdm_beta_publication_choices c SET active=false
 WHERE c.serial_number=$1 AND c.active AND c.operating_system=$2 AND c.server_id IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_beta_revision_bindings b WHERE b.choice_id=c.id)
 AND NOT EXISTS (SELECT 1 FROM mdm_declarations decl WHERE decl.identifier=$3 || c.id::text)
 AND EXISTS (SELECT 1 FROM mdm_ade_devices dev WHERE dev.server_id=c.server_id AND dev.serial_number=c.serial_number AND NOT dev.deleted)
 RETURNING c.id`, serial, os, betaPrefix)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// lockChoiceEnrolments takes the channel locks of every enrolment tied to the
// serial's active choices. They stop a checked-out Mac from enrolling between
// retireUnenrolledChoices' test and its write.
func lockChoiceEnrolments(ctx context.Context, tx pgx.Tx, serial, os string) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT b.enrolment_id FROM mdm_beta_publication_choices c
 JOIN mdm_beta_revision_bindings b ON b.choice_id=c.id
 WHERE c.serial_number=$1 AND c.active AND c.operating_system=$2
 UNION SELECT a.enrolment_id FROM mdm_beta_publication_choices c
 JOIN mdm_declarations decl ON decl.identifier=$3 || c.id::text
 JOIN mdm_declaration_assignments a ON a.declaration_id=decl.id
 WHERE c.serial_number=$1 AND c.active AND c.operating_system=$2`, serial, os, betaPrefix)
	if err != nil {
		return nil, err
	}
	enrolments, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(enrolments) == 0 {
		return nil, err
	}
	_, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: enrolments})
	return enrolments, err
}

// retireUnenrolledChoices retires the active choices of a serial with no
// current enrolment, once the held server's ADE record proves its assignment.
// That covers a choice saved before enrolment and one left by a checked-out
// enrolment, whose assignment goes too. Any enrolment that is not checked out
// keeps its choice, including one that is authenticating again. The caller
// holds the channel locks of the given enrolments.
func retireUnenrolledChoices(ctx context.Context, tx pgx.Tx, serial, os, server string, enrolments []uuid.UUID) ([]uuid.UUID, error) {
	// A disallow choice names no server, so the ADE record is read on the held one.
	rows, err := tx.Query(ctx, `UPDATE mdm_beta_publication_choices c SET active=false
 WHERE c.serial_number=$1 AND c.active AND c.operating_system=$2 AND (c.server_id=$4 OR c.server_id IS NULL)
 AND EXISTS (SELECT 1 FROM mdm_ade_devices dev WHERE dev.server_id=$4 AND dev.serial_number=c.serial_number AND NOT dev.deleted)
 AND NOT EXISTS (SELECT 1 FROM mdm_beta_revision_bindings b JOIN mdm_enrolments e ON e.id=b.enrolment_id
  WHERE b.choice_id=c.id AND NOT e.checked_out)
 AND NOT EXISTS (SELECT 1 FROM mdm_declarations decl JOIN mdm_declaration_assignments a ON a.declaration_id=decl.id
  JOIN mdm_enrolments e ON e.id=a.enrolment_id WHERE decl.identifier=$3 || c.id::text AND NOT e.checked_out)
 RETURNING c.id`, serial, os, betaPrefix, server)
	if err != nil {
		return nil, err
	}
	retired, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(retired) == 0 || len(enrolments) == 0 {
		return retired, err
	}
	_, err = tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments a USING mdm_declarations decl
 WHERE a.enrolment_id=ANY($1::uuid[]) AND decl.id=a.declaration_id AND decl.declaration_type=$2
 AND EXISTS (SELECT 1 FROM unnest($3::uuid[]) AS retired(id) WHERE decl.identifier=$4 || retired.id::text
  OR EXISTS (SELECT 1 FROM mdm_beta_revision_bindings b WHERE b.revision_id=decl.current_revision_id
   AND b.enrolment_id=a.enrolment_id AND b.choice_id=retired.id))`, enrolments, betaProgrammeDeclarationType, retired, betaPrefix)
	return retired, err
}

// setADEOnlyChoiceTx saves or withdraws a Mac require choice with an explicit
// minimum for an ADE-assigned serial that has not enrolled yet or has checked
// out, so Setup Assistant can ask for that build on the next enrolment. No declaration is
// made: there is no enrolment to assign it to. Re-save the choice after
// enrolment to deliver the programme declaration as well.
func setADEOnlyChoiceTx(ctx context.Context, tx pgx.Tx, input BetaChoice, connection betaprogramme.CatalogueBinding, held bool) (uuid.UUID, error) {
	withMinimum := input.Mode == betaprogramme.Require && input.MinimumOSVersion != ""
	if input.OS != "macOS" || (!withMinimum && input.Mode != "none") {
		return uuid.Nil, betaprogramme.ErrPolicyIneligible
	}
	if !held {
		var err error
		if connection, err = holdBetaDeliveryFence(ctx, tx); err != nil {
			return uuid.Nil, betaprogramme.ErrPolicyIneligible
		}
	}
	// Channel locks, then the credential row, then choice rows: the order of the
	// enrolled path and of Setup Assistant's read.
	enrolments, err := lockChoiceEnrolments(ctx, tx, input.Serial, input.OS)
	if err != nil {
		return uuid.Nil, err
	}
	if err := betaprogramme.HoldCurrentConnection(ctx, tx, connection); err != nil {
		return uuid.Nil, err
	}
	retired, err := retireUnenrolledChoices(ctx, tx, input.Serial, input.OS, connection.ServerID, enrolments)
	if err != nil {
		return uuid.Nil, err
	}
	if input.Mode == "none" {
		if len(retired) == 0 {
			return uuid.Nil, betaprogramme.ErrPolicyIneligible
		}
		return retired[0], nil
	}
	snapshot, err := betaprogramme.ReadCatalogueSnapshot(ctx, tx, connection)
	if err != nil || snapshot.Outcome != betaprogramme.CatalogueAvailable {
		return uuid.Nil, betaprogramme.ErrProgrammeUnavailable
	}
	for _, programme := range snapshot.Programmes {
		if programme.OS != input.OS || programme.SeedingPeriod != input.Programme {
			continue
		}
		choice := uuid.New()
		result, err := tx.Exec(ctx, `INSERT INTO mdm_beta_publication_choices(id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period,policy_mode,minimum_os_version,minimum_build_version)
 SELECT $1,server_id,$2,serial_number,document->>'profile_uuid',$3,$4,$5,$8,$9 FROM mdm_ade_devices
 WHERE server_id=$6 AND serial_number=$7 AND NOT deleted AND document->>'profile_uuid' IS NOT NULL`, choice, connection.CredentialRevision, input.OS, input.Programme, input.Mode, connection.ServerID, input.Serial, input.MinimumOSVersion, input.MinimumBuildVersion)
		if err != nil {
			return uuid.Nil, err
		}
		if result.RowsAffected() != 1 {
			return uuid.Nil, betaprogramme.ErrPolicyIneligible
		}
		return choice, nil
	}
	return uuid.Nil, betaprogramme.ErrProgrammeUnavailable
}

func insertDisallow(ctx context.Context, tx pgx.Tx, input BetaChoice, id, choice uuid.UUID) error {
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_beta_publication_choices(id,serial_number,operating_system,policy_mode) VALUES($1,$2,$3,'disallow')`, choice, input.Serial, input.OS); err != nil {
		return err
	}
	declaration, revision := uuid.New(), uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration',$2,$3)`, declaration, betaProgrammeDeclarationType, betaPrefix+choice.String()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"Beta":{"ProgramEnrollment":"AlwaysOff"}}')`, revision, declaration); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, revision, declaration); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), declaration, id)
	return err
}

func insertPrivateChoice(ctx context.Context, tx pgx.Tx, input BetaChoice, id, gen, choice uuid.UUID, b betaprogramme.CatalogueBinding) error {
	snapshot, err := betaprogramme.ReadCatalogueSnapshot(ctx, tx, b)
	if err != nil || snapshot.Outcome != betaprogramme.CatalogueAvailable {
		return betaprogramme.ErrProgrammeUnavailable
	}
	for _, programme := range snapshot.Programmes {
		if programme.OS != input.OS || programme.SeedingPeriod != input.Programme {
			continue
		}
		result, err := tx.Exec(ctx, `INSERT INTO mdm_beta_publication_choices(id,server_id,credential_revision,serial_number,profile_uuid,operating_system,seeding_period,policy_mode,minimum_os_version,minimum_build_version)
 SELECT $1,server_id,$2,serial_number,document->>'profile_uuid',$3,$4,$5,NULLIF($8,''),NULLIF($9,'') FROM mdm_ade_devices
 WHERE server_id=$6 AND serial_number=$7 AND NOT deleted AND document->>'profile_uuid' IS NOT NULL`, choice, b.CredentialRevision, input.OS, input.Programme, input.Mode, b.ServerID, input.Serial, input.MinimumOSVersion, input.MinimumBuildVersion)
		if err != nil {
			return err
		}
		if result.RowsAffected() != 1 {
			return betaprogramme.ErrNotCurrent
		}
		_, err = betaprogramme.BindChoiceHeld(ctx, tx, betaprogramme.RevisionOffer{Candidate: betaprogramme.Candidate{ServerID: b.ServerID, CredentialVersion: b.CredentialRevision, ChoiceID: choice, MaterialID: programme.ID}, EnrolmentID: id, AuthenticationGeneration: gen, DeclarationIdentifier: betaPrefix + choice.String()})
		return err
	}
	return betaprogramme.ErrProgrammeUnavailable
}
