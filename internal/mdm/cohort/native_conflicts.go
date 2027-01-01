package cohort

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"strings"
	"time"
)

// Acceptance describes final desired reservations. A worker must separately
// account for still-live native assignments, independent of outbox order.
func (s *Service) nativeConfigurationGuard(ctx context.Context, tx pgx.Tx, body Body, head *targetHead, prior *nativeReceipt) error {
	if body.Proposal.Kind == UpdateWorkload {
		if err := guardNativeUpdateBeside(ctx, tx, body, head.Enrolment, receiptAssignment(prior)); err != nil {
			return err
		}
	}
	// This qualifies competing native claims only. It never changes the
	// accepted grant's target or manufactures a new grant from group results.
	var agent *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT correlation.agent_device_id FROM mdm_enrolments e JOIN mdm_agent_device_correlations correlation ON correlation.device_channel_id=e.device_channel_id AND correlation.status='verified' WHERE e.id=$1`, head.Enrolment).Scan(&agent)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	layerGroups := []string{}
	rows, err := tx.Query(ctx, `SELECT DISTINCT a.group_id::text FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.selector_kind='group' AND r.state='claim' ORDER BY a.group_id::text LIMIT $1`, signedBound(s.limits.Rules)+1)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		layerGroups = append(layerGroups, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if uint64(len(layerGroups)) > s.limits.Rules {
		return ErrInvalid
	}
	fresh := []uuid.UUID{}
	if len(layerGroups) > 0 {
		if agent == nil {
			// Layer groups are never proven for an agentless target; see capture.
			return ErrConflict
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		d := Device{Groups: map[string]Membership{}}
		var until time.Time
		if err = s.groupMemberships(ctx, tx, &d, uuid.MustParse(head.Enrolment), agent, []Body{{Proposal: Proposal{Workload: Workload{IncludeGroups: layerGroups}}}}, now, map[string]cachedGroup{}, &until); err != nil {
			return err
		}
		for _, id := range layerGroups {
			m, ok := d.Groups[id]
			if !ok || m.Verdict == groups.VerdictUnknown {
				return ErrConflict
			}
			if m.Verdict == groups.VerdictTrue {
				fresh = append(fresh, uuid.MustParse(id))
			}
		}
	}
	entries, status, err := layercompose.CohortEntriesTx(ctx, tx, uuid.MustParse(head.Enrolment), agent, fresh, s.limits.Rules, s.limits.ResponseBytes)
	if err != nil {
		return err
	}
	if status != "selected" {
		return ErrConflict
	}
	combined := []layering.Entry{}
	for _, e := range entries {
		candidates := []layering.Candidate{}
		for _, c := range e.Candidates {
			if prior != nil && prior.AssignmentID != nil && prior.AssignmentRevision != nil && c.ID == *prior.AssignmentID && c.Revision == *prior.AssignmentRevision {
				continue
			}
			candidates = append(candidates, c)
		}
		combined = append(combined, layering.Entry{Key: e.Key, Candidates: candidates})
	}
	var count, sourceBytes uint64
	if err = tx.QueryRow(ctx, `SELECT count(*),COALESCE(sum(pg_column_size(r.payload)),0) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE a.enrolment_id=$1`, head.Enrolment).Scan(&count, &sourceBytes); err != nil {
		return err
	}
	if count > s.limits.Rules || sourceBytes > s.limits.ResponseBytes {
		return ErrInvalid
	}
	declarations, err := tx.Query(ctx, `SELECT a.id::text,d.identifier,d.declaration_type,r.payload FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE a.enrolment_id=$1 AND d.origin='operator' ORDER BY a.id`, head.Enrolment)
	if err != nil {
		return err
	}
	for declarations.Next() {
		var id, identifier, kind string
		var payload []byte
		if err = declarations.Scan(&id, &identifier, &kind, &payload); err != nil {
			declarations.Close()
			return err
		}
		if prior != nil && prior.AssignmentID != nil && id == *prior.AssignmentID {
			continue
		}
		key, e := layering.CanonicalKey(layering.Setting{Kind: "opaque", Name: identifier, OpaquePayload: payload, AuthoringKind: "native-declaration"})
		if e != nil {
			declarations.Close()
			return e
		}
		combined = append(combined, layering.Entry{Key: key, Candidates: []layering.Candidate{{ID: id, Revision: 1, Selector: "device", SelectorID: head.Enrolment, Authoring: "native-declaration", Desired: "present", Value: payload, Identifier: identifier, DeclarationType: kind}}})
	}
	err = declarations.Err()
	declarations.Close()
	if err != nil {
		return err
	}
	proposed, err := bodyEntries(body, head.Enrolment)
	if err != nil {
		return err
	}
	// An opted-in rollout cannot take over an existing setting or recompose an
	// existing PPPC unit on the target. Ordinary cohort reconciliation keeps its
	// established resolution rules.
	staged, err := stagedWorkload(ctx, tx, head.Workload)
	if err != nil {
		return err
	}
	if staged {
		for _, candidate := range proposed {
			for _, existing := range combined {
				sameUnit := strings.HasPrefix(candidate.Key, "pppc/") && strings.HasPrefix(existing.Key, "pppc/")
				if len(existing.Candidates) != 0 && (candidate.Key == existing.Key || sameUnit) {
					return ErrConflict
				}
			}
		}
	}
	combined = append(combined, proposed...)
	byKey := map[string][]layering.Candidate{}
	for _, e := range combined {
		byKey[e.Key] = append(byKey[e.Key], e.Candidates...)
	}
	merged := []layering.Entry{}
	for k, c := range byKey {
		merged = append(merged, layering.Entry{Key: k, Candidates: c})
	}
	if layering.Evaluate(merged, layering.Target{Device: head.Enrolment, ProfileRoute: "imperative"}).Status != "selected" {
		return ErrConflict
	}
	return nil
}
func receiptAssignment(n *nativeReceipt) any {
	if n != nil && n.AssignmentID != nil {
		return *n.AssignmentID
	}
	return nil
}
