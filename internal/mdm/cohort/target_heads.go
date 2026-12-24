package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// targetHead is exact accepted execution authority; definition-head movement
// alone cannot replace it or cancel retained work.
type targetHead struct {
	Workload   string  `json:"workload_id"`
	Enrolment  string  `json:"enrolment_id"`
	Revision   string  `json:"effective_revision_id"`
	Authority  string  `json:"authority_outbox_id"`
	Generation string  `json:"authentication_generation"`
	Present    bool    `json:"desired_present"`
	Receipt    *string `json:"native_receipt_id"`
}

func readTarget(ctx context.Context, tx pgx.Tx, workload, enrolment string, lock bool) (*targetHead, error) {
	query := `SELECT to_jsonb(h) FROM mdm_cohort_target_heads h WHERE workload_id=$1 AND enrolment_id=$2`
	if lock {
		query += ` FOR UPDATE`
	}
	var raw []byte
	err := tx.QueryRow(ctx, query, workload, enrolment).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var head targetHead
	if json.Unmarshal(raw, &head) != nil {
		return nil, ErrUnavailable
	}
	return &head, nil
}

// headKey is a target head's primary key: workload, then enrolment.
type headKey [2]string

// lockTargets locks every existing head of these workloads and enrolments in
// one statement and returns them. It takes the rows in enrolment then workload
// order, the order of a preview's decisions.
func lockTargets(ctx context.Context, tx pgx.Tx, workloads, enrolments []uuid.UUID) (map[headKey]*targetHead, error) {
	rows, err := tx.Query(ctx, `SELECT to_jsonb(h) FROM mdm_cohort_target_heads h WHERE h.workload_id=ANY($1::uuid[]) AND h.enrolment_id=ANY($2::uuid[]) ORDER BY h.enrolment_id,h.workload_id FOR UPDATE`, workloads, enrolments)
	return collectHeads(rows, err)
}

// collectHeads reads the result of a query for whole target heads.
func collectHeads(rows pgx.Rows, err error) (map[headKey]*targetHead, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	heads := map[headKey]*targetHead{}
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		var head targetHead
		if json.Unmarshal(raw, &head) != nil {
			return nil, ErrUnavailable
		}
		heads[headKey{head.Workload, head.Enrolment}] = &head
	}
	return heads, rows.Err()
}

// witnessChange is one row before and after a write. An absent side is left out.
type witnessChange struct {
	Old any `json:"old,omitempty"`
	New any `json:"new,omitempty"`
}

// sourceWitnesses hashes independently constructed complete intended rows BEFORE
// DML, in one statement and in no set order. Fixed source names prohibit
// caller-controlled SQL identifiers.
func sourceWitnesses(ctx context.Context, tx pgx.Tx, table string, changes []witnessChange) ([]HeadWitness, error) {
	var columns []string
	switch table {
	case "mdm_cohort_desired_revisions", "mdm_cohort_outbox":
		columns = []string{"id"}
	case "mdm_cohort_target_heads":
		columns = []string{"workload_id", "enrolment_id"}
	default:
		return nil, ErrInvalid
	}
	rows, err := tx.Query(ctx, `SELECT mdm_cohort_key_hash(change.item->'old',$2::text[]),mdm_cohort_key_hash(change.item->'new',$2::text[]),mdm_cohort_row_hash(change.item->'old'),mdm_cohort_row_hash(change.item->'new')
 FROM jsonb_array_elements($1::jsonb) AS change(item)`, mustJSON(changes), columns)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (HeadWitness, error) {
		var ok, nk, ov, nv []byte
		if err := row.Scan(&ok, &nk, &ov, &nv); err != nil {
			return HeadWitness{}, err
		}
		w := HeadWitness{Source: table, Operation: "UPDATE", OldKey: byteText(ok), NewKey: byteText(nk), OldRow: byteText(ov), NewRow: byteText(nv)}
		switch {
		case ov == nil:
			w.Operation = "INSERT"
		case nv == nil:
			w.Operation = "DELETE"
		}
		return w, nil
	})
}

// headMove is one target head before and after a publication. Old is nil for a
// target that had no head.
type headMove struct {
	old  *targetHead
	next targetHead
}

// writeTargets moves a set of target heads whose existing rows the caller has
// locked.
func writeTargets(ctx context.Context, tx pgx.Tx, moves []headMove) ([]HeadWitness, error) {
	if len(moves) == 0 {
		return nil, nil
	}
	changes, heads := make([]witnessChange, len(moves)), make([]targetHead, len(moves))
	for i, move := range moves {
		changes[i].New, heads[i] = move.next, move.next
		if move.old != nil {
			changes[i].Old = move.old
		}
	}
	witnesses, err := sourceWitnesses(ctx, tx, "mdm_cohort_target_heads", changes)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_cohort_target_heads SELECT * FROM jsonb_populate_recordset(NULL::mdm_cohort_target_heads,$1::jsonb) ON CONFLICT(workload_id,enrolment_id)DO UPDATE SET effective_revision_id=EXCLUDED.effective_revision_id,authority_outbox_id=EXCLUDED.authority_outbox_id,authentication_generation=EXCLUDED.authentication_generation,desired_present=EXCLUDED.desired_present,native_receipt_id=EXCLUDED.native_receipt_id`, mustJSON(heads))
	return witnesses, err
}

// insertGrants writes the pending grant that each target head will name.
func insertGrants(ctx context.Context, tx pgx.Tx, heads []targetHead, now time.Time) ([]HeadWitness, error) {
	if len(heads) == 0 {
		return nil, nil
	}
	grants := make([]map[string]any, len(heads))
	for i, head := range heads {
		grants[i] = map[string]any{"id": head.Authority, "revision_id": head.Revision, "workload_id": head.Workload, "enrolment_id": head.Enrolment, "authentication_generation": head.Generation, "desired_present": head.Present, "state": "pending", "native_id": nil, "reason": nil, "updated_at": now, "observation_state": "unknown", "observation_report_id": nil, "observation_at": nil, "observation_reason": nil, "observation_checked_at": nil, "delivery_state": "unknown", "observation_projection_id": nil}
	}
	// Use PostgreSQL's canonical timestamp JSON for full-row digest equality.
	rows, err := tx.Query(ctx, `SELECT to_jsonb(item) FROM jsonb_populate_recordset(NULL::mdm_cohort_outbox,$1::jsonb) AS item`, mustJSON(grants))
	if err != nil {
		return nil, err
	}
	canonical, err := pgx.CollectRows(rows, pgx.RowTo[json.RawMessage])
	if err != nil {
		return nil, err
	}
	changes := make([]witnessChange, len(canonical))
	for i, row := range canonical {
		changes[i].New = row
	}
	witnesses, err := sourceWitnesses(ctx, tx, "mdm_cohort_outbox", changes)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_cohort_outbox SELECT * FROM jsonb_populate_recordset(NULL::mdm_cohort_outbox,$1::jsonb)`, mustJSON(canonical))
	return witnesses, err
}

// supersedeGrants ends the grants that still have work to do. It locks them in
// the order given and leaves a finished grant alone.
func supersedeGrants(ctx context.Context, tx pgx.Tx, ids []string) ([]HeadWitness, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	const reason = "A newer exact target grant superseded this unfinished work."
	rows, err := tx.Query(ctx, `SELECT to_jsonb(o) FROM unnest($1::text[]) WITH ORDINALITY AS prior(id,position) JOIN mdm_cohort_outbox o ON o.id=prior.id::uuid
 WHERE o.state IN ('pending','blocked') ORDER BY prior.position FOR UPDATE OF o`, ids)
	if err != nil {
		return nil, err
	}
	unfinished, err := pgx.CollectRows(rows, pgx.RowTo[json.RawMessage])
	if err != nil || len(unfinished) == 0 {
		return nil, err
	}
	changes, superseded := make([]witnessChange, len(unfinished)), make([]string, len(unfinished))
	for i, raw := range unfinished {
		var row map[string]any
		if json.Unmarshal(raw, &row) != nil {
			return nil, ErrUnavailable
		}
		id, ok := row["id"].(string)
		if !ok {
			return nil, ErrUnavailable
		}
		// Existing timestamp is intentionally retained; state transition has no clock
		// significance and its expected full row is known before the update.
		row["state"], row["reason"] = "superseded", reason
		changes[i], superseded[i] = witnessChange{Old: raw, New: row}, id
	}
	witnesses, err := sourceWitnesses(ctx, tx, "mdm_cohort_outbox", changes)
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_cohort_outbox SET state='superseded',reason=$2 WHERE id=ANY($1::text[]::uuid[])`, superseded, reason)
	return witnesses, err
}

// decisionRow is one row of mdm_cohort_publication_decisions.
type decisionRow struct {
	Publication         string   `json:"publication_id"`
	Workload            string   `json:"workload_id"`
	Device              string   `json:"device_id"`
	Enrolment           *string  `json:"enrolment_id"`
	Generation          *string  `json:"authentication_generation"`
	Kind                Kind     `json:"workload_kind"`
	Class               Class    `json:"target_class"`
	Delta               Delta    `json:"delta"`
	Previous            *string  `json:"previous_revision"`
	Desired             *string  `json:"desired_revision"`
	Explanation         Decision `json:"explanation"`
	EffectiveRevision   *string  `json:"effective_revision_id"`
	Authority           *string  `json:"authority_outbox_id"`
	AuthorityGeneration *string  `json:"authority_generation"`
}

func insertDecisions(ctx context.Context, tx pgx.Tx, decisions []decisionRow) error {
	if len(decisions) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_cohort_publication_decisions(publication_id,workload_id,device_id,enrolment_id,authentication_generation,workload_kind,target_class,delta,previous_revision,desired_revision,explanation,effective_revision_id,authority_outbox_id,authority_generation)
 SELECT publication_id,workload_id,device_id,enrolment_id,authentication_generation,workload_kind,target_class,delta,previous_revision,desired_revision,explanation,effective_revision_id,authority_outbox_id,authority_generation
 FROM jsonb_populate_recordset(NULL::mdm_cohort_publication_decisions,$1::jsonb)`, mustJSON(decisions))
	return err
}
