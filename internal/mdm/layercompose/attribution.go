package layercompose

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

func optionalUUID(value *uuid.UUID) string {
	if value == nil {
		return ""
	}
	return value.String()
}

type currentClaimState struct {
	revision    int64
	state       string
	preexisting bool
}

func loadClaimStates(ctx context.Context, tx pgx.Tx, prior []claimInput, cutoff time.Time) (map[uuid.UUID]currentClaimState, error) {
	ids := make([]uuid.UUID, 0, len(prior))
	for _, input := range prior {
		ids = append(ids, input.AssignmentID)
	}
	result := map[uuid.UUID]currentClaimState{}
	if len(ids) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT a.id,a.current_revision,r.state,r.created_at<=$2 FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.id=ANY($1)`, ids, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var state currentClaimState
		if err := rows.Scan(&id, &state.revision, &state.state, &state.preexisting); err != nil {
			return nil, err
		}
		result[id] = state
	}
	return result, rows.Err()
}

// attributeChanges compares full claimant sets, not just the winner. A
// priority edit may change the winner without revising either assignment; a
// membership edit may remove a suppressed claimant and later expose a grant.
func attributeChanges(before, after []layering.Selected, oldInputs, newInputs []claimInput, currentStates map[uuid.UUID]currentClaimState, oldTarget, newTarget, oldAdapter, newAdapter string, agents ...string) []map[string]any {
	oldByKey := map[string]layering.Selected{}
	newByKey := map[string]layering.Selected{}
	keys := map[string]bool{}
	for _, item := range before {
		oldByKey[item.Key] = item
		keys[item.Key] = true
	}
	for _, item := range after {
		newByKey[item.Key] = item
		keys[item.Key] = true
	}
	prior := map[uuid.UUID]claimInput{}
	current := map[uuid.UUID]claimInput{}
	for _, item := range oldInputs {
		prior[item.AssignmentID] = item
	}
	for _, item := range newInputs {
		current[item.AssignmentID] = item
	}
	var causes []map[string]any
	for key := range keys {
		old, hadOld := oldByKey[key]
		next, hasNew := newByKey[key]
		agentChanged := len(agents) == 2 && agents[0] != agents[1]
		if hadOld && hasNew && oldTarget == newTarget && !agentChanged && oldAdapter == newAdapter && old.Desired == next.Desired && bytes.Equal(old.Value, next.Value) && reflect.DeepEqual(old.Source, next.Source) && reflect.DeepEqual(old.SuppressedSources, next.SuppressedSources) {
			continue
		}
		members := map[uuid.UUID]bool{}
		for _, selected := range []layering.Selected{old, next} {
			if selected.Source.AssignmentID != "" {
				if id, err := canonicalid.Read(selected.Source.AssignmentID); err == nil {
					members[id] = true
				}
			}
			for _, suppressed := range selected.SuppressedSources {
				if id, err := canonicalid.Read(suppressed.AssignmentID); err == nil {
					members[id] = true
				}
			}
		}
		found := false
		add := func(kind string, item claimInput) {
			causes = append(causes, map[string]any{"key": key, "kind": kind, "assignmentId": item.AssignmentID.String(), "revision": item.Revision, "groupId": func() string {
				if item.SelectorKind == "group" {
					return item.SelectorID.String()
				}
				return ""
			}(), "priorityRevision": item.PriorityRevision, "selectorRevision": item.SelectorRevision})
			found = true
		}
		for id := range members {
			was, hadWas := prior[id]
			now, hasNow := current[id]
			switch {
			case !hadWas && hasNow:
				// A pre-existing group revision becoming visible to this device
				// is membership, not newly authored policy.
				state, exists := currentStates[id]
				if now.SelectorKind == "group" && exists && state.preexisting && state.revision == now.Revision && state.state == "claim" {
					add("membership", now)
				} else {
					add("authoring", now)
				}
			case hadWas && !hasNow:
				state, exists := currentStates[id]
				if exists && state.revision == was.Revision && state.state == "claim" && was.SelectorKind == "group" {
					add("membership", was)
				} else {
					add("authoring", was)
				}
			case hadWas && hasNow:
				if was.Revision != now.Revision {
					add("authoring", now)
				}
				if was.SelectorKind == "group" && now.SelectorKind == "group" {
					if !reflect.DeepEqual(was.PriorityRevision, now.PriorityRevision) {
						add("priority", now)
					}
					if !reflect.DeepEqual(was.SelectorRevision, now.SelectorRevision) {
						add("membership", now)
					}
				}
			}
		}
		if oldTarget != newTarget || agentChanged {
			causes = append(causes, map[string]any{"key": key, "kind": "correlation", "targeting": newTarget})
			found = true
		}
		if oldAdapter != "" && oldAdapter != newAdapter {
			causes = append(causes, map[string]any{"key": key, "kind": "adapter", "adapterVersion": newAdapter})
			found = true
		}
		if newTarget == "carried-forward" && oldTarget != "carried-forward" {
			causes = append(causes, map[string]any{"key": key, "kind": "carried-forward"})
			found = true
		}
		if !found {
			source := old.Source
			if hasNew {
				source = next.Source
			}
			causes = append(causes, map[string]any{"key": key, "kind": "authoring", "assignmentId": source.AssignmentID, "revision": source.Revision})
		}
	}
	sortCauses(causes)
	return causes
}

// A selected evaluation after a conflict must also cite the *blocked*
// claimant whose group membership disappeared. Comparing only accepted and
// new claim inputs loses that claimant: neither generation contains it.
func resolvedConflictMembershipCauses(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, current []claimInput, selected []layering.Selected) ([]map[string]any, error) {
	var latest *uuid.UUID
	var status string
	if err := tx.QueryRow(ctx, `SELECT latest_evaluation_id,status FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&latest, &status); err != nil {
		return nil, err
	}
	if status != "conflict" || latest == nil {
		return nil, nil
	}
	var evaluated time.Time
	if err := tx.QueryRow(ctx, `SELECT evaluated_at FROM mdm_layer_evaluations WHERE id=$1`, latest).Scan(&evaluated); err != nil {
		return nil, err
	}
	currentIDs := make(map[uuid.UUID]bool, len(current))
	for _, input := range current {
		currentIDs[input.AssignmentID] = true
	}
	selectedKeys := make(map[string]bool, len(selected))
	for _, entry := range selected {
		selectedKeys[entry.Key] = true
	}
	rows, err := tx.Query(ctx, `SELECT canonical_key,claimants FROM mdm_layer_conflicts WHERE evaluation_id=$1`, latest)
	if err != nil {
		return nil, err
	}
	type priorConflict struct {
		key       string
		claimants []layering.Source
	}
	var conflicts []priorConflict
	for rows.Next() {
		var key string
		var raw []byte
		if err := rows.Scan(&key, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		var claimants []layering.Source
		if err := json.Unmarshal(raw, &claimants); err != nil {
			rows.Close()
			return nil, err
		}
		conflicts = append(conflicts, priorConflict{key, claimants})
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	var prior []claimInput
	for _, conflict := range conflicts {
		if !selectedKeys[conflict.key] {
			continue
		}
		for _, source := range conflict.claimants {
			id, err := canonicalid.Read(source.AssignmentID)
			if err == nil && source.SelectorKind == "group" && !currentIDs[id] {
				prior = append(prior, claimInput{AssignmentID: id, Revision: source.Revision, SelectorKind: "group", SelectorRevision: source.SelectorRevision})
			}
		}
	}
	states, err := loadClaimStates(ctx, tx, prior, evaluated)
	if err != nil {
		return nil, err
	}
	var causes []map[string]any
	for _, conflict := range conflicts {
		if !selectedKeys[conflict.key] {
			continue
		}
		for _, source := range conflict.claimants {
			id, err := canonicalid.Read(source.AssignmentID)
			if err != nil || source.SelectorKind != "group" || currentIDs[id] {
				continue
			}
			state, exists := states[id]
			if !exists || state.revision != source.Revision || state.state != "claim" || !state.preexisting {
				continue
			}
			causes = append(causes, map[string]any{"key": conflict.key, "kind": "membership", "assignmentId": source.AssignmentID, "revision": source.Revision, "groupId": source.SelectorID, "selectorRevision": source.SelectorRevision, "priorityRevision": source.GroupPriorityRevision})
		}
	}
	return causes, nil
}

func sortCauses(causes []map[string]any) {
	sort.Slice(causes, func(i, j int) bool {
		a, b := causes[i], causes[j]
		if a["key"] != b["key"] {
			return a["key"].(string) < b["key"].(string)
		}
		if a["kind"] != b["kind"] {
			return a["kind"].(string) < b["kind"].(string)
		}
		left, right := fmt.Sprint(a["assignmentId"]), fmt.Sprint(b["assignmentId"])
		if left != right {
			return left < right
		}
		av, _ := a["revision"].(int64)
		bv, _ := b["revision"].(int64)
		return av < bv
	})
}
