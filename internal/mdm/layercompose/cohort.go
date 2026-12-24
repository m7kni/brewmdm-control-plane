package layercompose

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// MaterialiseCohortTx uses only immutable bytes from the accepted durable grant.
// A raw caller cannot supply alternate material under somebody else's receipt.
func (a *Authoring) MaterialiseCohortTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, authority *mdm.AcceptedCohortAuthority, prior uuid.UUID, key string) (uuid.UUID, error) {
	if err := authority.Require(tx, scope, "profile"); err != nil {
		return uuid.Nil, err
	}
	if prior == uuid.Nil && !authority.Present() {
		return uuid.Nil, nil
	}
	var body struct {
		ProfileRaw []byte `json:"profileRaw"`
	}
	if json.Unmarshal(authority.Body(), &body) != nil {
		return uuid.Nil, ErrInvalid
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), authority.EnrolmentID())
	if err != nil {
		return uuid.Nil, err
	}
	action := "RemoveProfile"
	if authority.Present() {
		action = "InstallProfile"
		if a.validator == nil {
			return uuid.Nil, ErrInvalid
		}
		if _, err = a.validator.Validate(body.ProfileRaw, target); err != nil {
			return uuid.Nil, err
		}
	}
	required, err := mdmschema.RequiredAccessRight(action, target)
	if err != nil {
		return uuid.Nil, err
	}
	var rights int64
	err = tx.QueryRow(ctx, `SELECT rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=$1`, authority.EnrolmentID()).Scan(&rights)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, err
	}
	if err != nil || !mdmschema.AllowsAccessRight(rights, required) {
		return uuid.Nil, ErrForbidden
	}
	if prior == uuid.Nil {
		if !authority.Present() {
			return uuid.Nil, nil
		}
		result, err := a.createTx(ctx, tx, scope, authority.Session(), AssignmentInput{SelectorKind: "device", EnrolmentID: authority.EnrolmentID(), DisplayName: "Cohort profile", ProfileRaw: body.ProfileRaw}, key, authority)
		if err == nil {
			_, err = tx.Exec(ctx, `UPDATE mdm_layer_assignments SET cohort_workload_id=$2 WHERE id=$1`, result.AssignmentID, authority.WorkloadID())
		}
		return result.AssignmentID, err
	}
	var owned bool
	err = tx.QueryRow(ctx, `SELECT cohort_workload_id=$2 FROM mdm_layer_assignments WHERE id=$1 AND enrolment_id=$3`, prior, authority.WorkloadID(), authority.EnrolmentID()).Scan(&owned)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, err
	}
	if err != nil || !owned {
		return uuid.Nil, ErrForbidden
	}
	input := RevisionInput{State: "retracted"}
	if authority.Present() {
		input = RevisionInput{State: "claim", ProfileRaw: body.ProfileRaw}
	}
	result, err := a.reviseTx(ctx, tx, scope, authority.Session(), prior, input, key, authority)
	return result.AssignmentID, err
}
