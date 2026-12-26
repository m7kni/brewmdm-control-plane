package pkgcatalogue

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ScriptStream is one output stream as the Mac reported it, cut at the limit.
type ScriptStream struct {
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"`
}

// ScriptOutput is what the Mac reported for one script step.
type ScriptOutput struct {
	StepID     string       `json:"stepId"`
	Outcome    string       `json:"outcome"`
	ExitCode   *int         `json:"exitCode"`
	Signal     *int         `json:"signal"`
	StartedAt  *time.Time   `json:"startedAt"`
	FinishedAt *time.Time   `json:"finishedAt"`
	Stdout     ScriptStream `json:"stdout"`
	Stderr     ScriptStream `json:"stderr"`
}

// ReadScriptOutput returns the output of one step. It is read from the run, never
// copied, so it goes when the run's output expires. Script output needs the right
// to run scripts as well as the right to read the fleet.
func (s *Service) ReadScriptOutput(ctx context.Context, session auth.Session, itemID, stepID uuid.UUID) (ScriptOutput, error) {
	who, err := browserActor(session)
	if err != nil {
		return ScriptOutput{}, err
	}
	if itemID == uuid.Nil || stepID == uuid.Nil {
		return ScriptOutput{}, ErrInvalid
	}
	out := ScriptOutput{StepID: stepID.String()}
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		_, sc, err := who.resolveScope(ctx, tx, session, opCatalogueStepOutput, authz.FleetRead, auth.LockNone, authz.ScriptsRun)
		if err != nil {
			return err
		}
		var enrolmentID uuid.UUID
		err = tx.QueryRow(ctx, `SELECT st.enrolment_id,run.outcome,run.exit_code::integer,run.signal::integer,run.started_at,run.finished_at,
 run.stdout_text,run.stdout_truncated,run.stderr_text,run.stderr_truncated
 FROM mdm_package_catalogue_script_steps st
 JOIN script_work_runs run ON run.device_id=st.device_id AND run.entry_id=st.request_id AND run.spent
 WHERE st.id=$1 AND st.item_id=$2 AND run.expired_at IS NULL`, stepID, itemID).Scan(&enrolmentID, &out.Outcome, &out.ExitCode, &out.Signal, &out.StartedAt, &out.FinishedAt,
			&out.Stdout.Text, &out.Stdout.Truncated, &out.Stderr.Text, &out.Stderr.Truncated)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if sc.restricted {
			decision, err := auth.Decide(ctx, tx, sc.actor, opCatalogueStepOutput, devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolmentID})
			if err != nil {
				return err
			}
			if decision.Result == auth.Invisible {
				return ErrNotFound
			}
			if decision.Result != auth.Permit {
				return ErrForbidden
			}
			_, covered, err := enrolmentCoveredByItemOfferOrAssignment(ctx, tx, itemID, uuid.Nil, enrolmentID, false)
			if err != nil {
				return err
			}
			if !covered {
				return ErrNotFound
			}
		}
		return nil
	})
	if err != nil {
		return ScriptOutput{}, err
	}
	for _, at := range []*time.Time{out.StartedAt, out.FinishedAt} {
		if at != nil {
			*at = at.UTC()
		}
	}
	return out, nil
}
