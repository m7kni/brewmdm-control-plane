package appinstall

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

func (s *Service) MaterialiseCohortTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, authority *mdm.AcceptedCohortAuthority) (Delivery, error) {
	if err := authority.Require(tx, scope, "app"); err != nil {
		return Delivery{}, err
	}
	var body struct {
		Application *Input `json:"application"`
	}
	if json.Unmarshal(authority.Body(), &body) != nil || body.Application == nil || !authority.Present() {
		return Delivery{}, ErrInvalidDelivery
	}
	input := *body.Application
	input.EnrolmentID = authority.EnrolmentID().String()
	return s.createTx(ctx, tx, scope, authority.Session(), input, nil, catalogueAuthority{}, authority)
}

// WithdrawCohortTx stops only an earlier command owned by this workload. An
// in-flight install cannot be recalled; the item remains blocked rather than
// pretending that withdrawal undoes an installed application's state.
func (s *Service) WithdrawCohortTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, authority *mdm.AcceptedCohortAuthority, prior uuid.UUID) error {
	if err := authority.Require(tx, scope, "app"); err != nil {
		return err
	}
	if prior == uuid.Nil {
		return nil
	}
	var owned bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_cohort_native_receipts n WHERE n.delivery_id=$1 AND n.enrolment_id=$2 AND n.workload_id=$3 AND n.kind='app')`, prior, authority.EnrolmentID(), authority.WorkloadID()).Scan(&owned); err != nil {
		return err
	}
	if !owned {
		return ErrForbidden
	}
	var state string
	if err := tx.QueryRow(ctx, `SELECT queue.state FROM mdm_enterprise_application_deliveries delivery JOIN mdm_commands command ON command.command_uuid=delivery.command_uuid JOIN mdm_enrolment_queue queue ON queue.command_id=command.id AND queue.enrolment_id=delivery.enrolment_id JOIN mdm_cohort_native_receipts receipt ON receipt.delivery_id=delivery.id AND receipt.command_id=command.id AND receipt.queue_id=queue.id AND receipt.enrolment_id=delivery.enrolment_id AND receipt.workload_id=$3 WHERE delivery.id=$1 AND delivery.enrolment_id=$2 ORDER BY receipt.id LIMIT 1 FOR UPDATE OF delivery,queue`, prior, authority.EnrolmentID(), authority.WorkloadID()).Scan(&state); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	inFlight := state == "in_flight"
	if inFlight {
		return ErrInvalidDelivery
	}
	_, err := tx.Exec(ctx, `UPDATE mdm_enrolment_queue queue SET state='parked',parked_at=clock_timestamp(),park_reason='cohort_application_assignment_superseded',updated_at=clock_timestamp() FROM mdm_commands command,mdm_enterprise_application_deliveries delivery WHERE queue.command_id=command.id AND command.command_uuid=delivery.command_uuid AND queue.enrolment_id=delivery.enrolment_id AND delivery.id=$1 AND delivery.enrolment_id=$2 AND queue.state='queued'`, prior, authority.EnrolmentID())
	return err
}

// ValidateCohortTarget applies the command checks of an application delivery to
// a target and the access rights its enrolment was issued.
func (*Service) ValidateCohortTarget(target mdmschema.Target, rights int64) error {
	for _, kind := range []string{"InstallEnterpriseApplication", "InstalledApplicationList"} {
		required, err := mdmschema.RequiredAccessRight(kind, target)
		if err != nil || !mdmschema.AllowsAccessRight(rights, required) {
			return ErrForbidden
		}
	}
	return nil
}
