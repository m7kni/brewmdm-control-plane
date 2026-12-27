package cohort

import (
	"context"
	"sort"
	"strconv"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
)

type reservation struct {
	Head   targetHead     `json:"head"`
	Body   Body           `json:"body"`
	Native *nativeReceipt `json:"native,omitempty"`
}

func hold(d *Decision, code, source, revision, detail string) {
	if d.Class == Unknown || d.Class == Conflicting {
		return
	}
	d.Class = Conflicting
	d.DesiredRevision = ""
	d.Delta = Unchanged
	d.Layer = nil
	d.Reasons = append(d.Reasons, Reason{code, source, revision, detail})
}

// mergeConflicts monotonically grows the held set. Every pass rebuilds the
// projected state from retained authority, so fallback claims are never lost.
func (s *Service) mergeConflicts(ctx context.Context, tx pgx.Tx, reads *captureReads, d Device, bodies []Body, decisions []Decision, retained []reservation) error {
	prior := map[string]reservation{}
	for _, r := range retained {
		prior[r.Head.Workload] = r
	}
	indices := map[string]int{}
	for i, b := range bodies {
		indices[b.Proposal.ID] = i
	}
	// Exact native layer identities are deduplicated only against an unmodified
	// assignment revision in the current receipt. Operator edits remain claimants.
	ownsProjected := func(r reservation) bool {
		if i, ok := indices[r.Head.Workload]; ok && (decisions[i].Class == Included || decisions[i].Class == Excluded) {
			return true
		}
		return r.Native != nil && r.Native.Outbox == r.Head.Authority && r.Native.MaterialDigest == r.Body.Proposal.Revision
	}
	holdUnreadableDeadlineChanges(enforcementParser(ctx), bodies, decisions, retained)
	native := append([]layering.Entry{}, d.BaseLayers...)
	nativeDeclarations := map[string][2]string{}
	nativeUpdates := map[string]string{}
	nativeUpdatePayloads := map[string][]byte{}
	// Include operator native declarations; exact current cohort assignment rows
	// are represented by the reservation instead, never merely by declaration ID.
	if canonicalid.Valid(d.EnrolmentID) {
		operator, err := reads.nativeDeclarations.get(ctx, tx, uuid.MustParse(d.EnrolmentID))
		if err != nil {
			return err
		}
		for _, item := range operator {
			nativeDeclarations[item.assignment] = [2]string{item.declaration, item.revision}
			if isUpdateDeclarationType(item.kind) {
				nativeUpdates[item.assignment] = item.kind
				nativeUpdatePayloads[item.assignment] = item.payload
			}
			key, err := layering.CanonicalKey(layering.Setting{Kind: "opaque", Name: item.identifier, OpaquePayload: item.payload, AuthoringKind: "native-declaration"})
			if err != nil {
				return err
			}
			native = append(native, layering.Entry{Key: key, Candidates: []layering.Candidate{{ID: item.assignment, Revision: 1, Selector: "device", SelectorID: d.EnrolmentID, Authoring: "native-declaration", Desired: "present", Value: item.payload, Identifier: item.identifier, DeclarationType: item.kind}}})
		}
	}
	for pass := 0; pass <= len(bodies); pass++ {
		before := 0
		for _, v := range decisions {
			if v.Class == Unknown || v.Class == Conflicting {
				before++
			}
		}
		unknownConfiguration := false
		for _, v := range decisions {
			if v.Class == Unknown && configurationKind(v.Kind) {
				unknownConfiguration = true
			}
		}
		if unknownConfiguration {
			for i := range decisions {
				if decisions[i].Class == Included && configurationKind(decisions[i].Kind) {
					decisions[i].Class = Unknown
					decisions[i].DesiredRevision = ""
					decisions[i].Delta = Unchanged
					decisions[i].Layer = nil
					decisions[i].Reasons = append(decisions[i].Reasons, Reason{"configuration-generation-held", decisions[i].WorkloadID, "", "Another configuration lacks proven target authority; this generation is held."})
				}
			}
		}
		merged := map[string]Body{}
		origins := map[string]string{}
		for id, r := range prior {
			if r.Head.Present {
				merged[id] = r.Body
				origins[id] = "retained-desired"
			}
		}
		for i, b := range bodies {
			switch decisions[i].Class {
			case Included:
				// A target that keeps its earlier library revision keeps the
				// retained desired body, not the proposed one.
				if libraryRevisionRetained(decisions[i]) {
					continue
				}
				merged[b.Proposal.ID] = b
				origins[b.Proposal.ID] = "proposed"
			case Excluded:
				delete(merged, b.Proposal.ID)
			}
		}
		ids := []string{}
		for id := range merged {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if uint64(len(ids)) > s.limits.Workloads {
			return ErrInvalid
		}
		resources := map[string][]string{}
		entries := []layering.Entry{}
		for _, entry := range native {
			kept := []layering.Candidate{}
			for _, c := range entry.Candidates {
				duplicate := false
				for _, r := range retained {
					n := r.Native
					if !ownsProjected(r) || n == nil || n.AssignmentID == nil || *n.AssignmentID != c.ID {
						continue
					}
					if n.AssignmentRevision != nil && *n.AssignmentRevision == c.Revision {
						duplicate = true
					}
					if actual, ok := nativeDeclarations[c.ID]; ok && n.DeclarationID != nil && n.DeclarationRevisionID != nil && actual == [2]string{*n.DeclarationID, *n.DeclarationRevisionID} {
						duplicate = true
					}
				}
				if !duplicate {
					kept = append(kept, c)
				}
			}
			if len(kept) > 0 {
				entries = append(entries, layering.Entry{Key: entry.Key, Candidates: kept})
			}
		}

		// A still-live operator update assignment competes for the same exclusive
		// device resource. An assignment a retained cohort grant materialised is
		// that grant's own native effect and is already represented by it.
		ownedNative := map[string]bool{}
		for _, r := range retained {
			if r.Native != nil && r.Native.AssignmentID != nil {
				ownedNative[*r.Native.AssignmentID] = true
			}
		}
		nativeAssignments := make([]string, 0, len(nativeUpdates))
		for assignment := range nativeUpdates {
			nativeAssignments = append(nativeAssignments, assignment)
		}
		sort.Strings(nativeAssignments)
		updates := []updateParticipant{}
		for _, assignment := range nativeAssignments {
			if !ownedNative[assignment] {
				updates = append(updates, updateParticipant{id: assignment, kind: nativeUpdates[assignment], payload: nativeUpdatePayloads[assignment]})
			}
		}
		claimBytes := uint64(0)
		latestScopes := map[string]string{}
		for _, id := range ids {
			b := merged[id]
			if b.Application != nil {
				key := "application/" + b.Application.BundleIdentifier
				resources[key] = append(resources[key], id)
			}
			if b.Proposal.Kind == UpdateWorkload {
				updates = append(updates, updateParticipant{id: id, kind: b.DeclarationType, payload: b.DeclarationPayload})
				if scope := latestDeclarationScope(b.DeclarationIdentifier); scope != "" {
					latestScopes[id] = scope
				}
			}
			if configurationKind(b.Proposal.Kind) {
				items, e := bodyEntries(b, d.EnrolmentID)
				if e != nil {
					return e
				}
				entries = append(entries, items...)
				claimBytes += uint64(len(mustJSON(items)))
			}
		}
		for i, id := range ids {
			if scope := latestScopes[id]; scope != "" {
				for _, other := range ids[i+1:] {
					if competingLatestScopes(scope, latestScopes[other]) {
						resources["update-policy/scope/"+id+"/"+other] = []string{id, other}
					}
				}
			}
		}
		addUpdateResources(enforcementParser(ctx), resources, updates)
		if uint64(len(entries)) > s.limits.Rules || claimBytes > s.limits.ResponseBytes {
			return ErrInvalid
		}
		attribute := func(decision *Decision, participants []string) {
			for _, id := range participants {
				origin := origins[id]
				revision := ""
				detail := ""
				if b, ok := merged[id]; ok {
					revision = b.Proposal.Revision
					if origin == "retained-desired" {
						r := prior[id]
						detail = "Retained desired participant for target " + d.EnrolmentID + "; accepted revision " + r.Head.Revision + "; exact grant " + r.Head.Authority + "."
					} else {
						detail = "Proposed desired participant for target " + d.EnrolmentID + "."
					}
				}
				if origin == "" {
					origin = "native-assignment"
					detail = "Current native assignment participant for target " + d.EnrolmentID + "."
					for _, entry := range entries {
						for _, c := range entry.Candidates {
							if c.ID == id {
								revision = strconv.FormatInt(c.Revision, 10)
							}
						}
					}
					if actual, ok := nativeDeclarations[id]; ok {
						revision = actual[1]
						detail += " Declaration " + actual[0] + "; exact native revision " + actual[1] + "."
					}
					for _, r := range retained {
						if r.Native != nil && r.Native.AssignmentID != nil && *r.Native.AssignmentID == id {
							detail += " Cohort workload " + r.Head.Workload + "; native origin grant " + r.Native.Outbox + "; material " + r.Native.MaterialDigest + "."
						}
					}
				}
				candidate := Reason{"conflict-participant-" + origin, id, revision, detail}
				duplicate := false
				for _, r := range decision.Reasons {
					if r == candidate {
						duplicate = true
					}
				}
				if !duplicate {
					decision.Reasons = append(decision.Reasons, candidate)
				}
			}
		}
		resourceKeys := []string{}
		for key := range resources {
			resourceKeys = append(resourceKeys, key)
		}
		sort.Strings(resourceKeys)
		for _, key := range resourceKeys {
			participants := resources[key]
			if len(participants) < 2 {
				continue
			}
			for _, id := range participants {
				if i, ok := indices[id]; ok {
					hold(&decisions[i], "workload-resource-conflict", key, merged[id].Proposal.Revision, "Retained or proposed desired workloads claim the same exclusive resource.")
					attribute(&decisions[i], participants)
				}
			}
		}
		byKey := map[string][]layering.Candidate{}
		for _, e := range entries {
			byKey[e.Key] = append(byKey[e.Key], e.Candidates...)
		}
		keys := []string{}
		for k := range byKey {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		combinedEntries := []layering.Entry{}
		for _, k := range keys {
			combinedEntries = append(combinedEntries, layering.Entry{Key: k, Candidates: byKey[k]})
		}
		selection := layering.Evaluate(combinedEntries, d.LayerTarget)
		layerParticipants := []string{}
		seenParticipant := map[string]bool{}
		for _, conflict := range selection.Conflicts {
			for _, claimant := range conflict.Claimants {
				if !seenParticipant[claimant.AssignmentID] {
					seenParticipant[claimant.AssignmentID] = true
					layerParticipants = append(layerParticipants, claimant.AssignmentID)
				}
			}
		}
		for _, claimant := range selection.Claimants {
			if !seenParticipant[claimant.AssignmentID] {
				seenParticipant[claimant.AssignmentID] = true
				layerParticipants = append(layerParticipants, claimant.AssignmentID)
			}
		}
		sort.Strings(layerParticipants)
		invalid := selection.Status != "selected" || d.BaseLayerStatus != "" && d.BaseLayerStatus != "selected"
		for i := range decisions {
			if !configurationKind(decisions[i].Kind) {
				continue
			}
			if d.GroupTargetUnknown && decisions[i].Class == Included {
				decisions[i].Class = Unknown
				decisions[i].DesiredRevision = ""
				decisions[i].Delta = Unchanged
				decisions[i].Reasons = append(decisions[i].Reasons, Reason{"layer-group-unproven", decisions[i].WorkloadID, "", "An existing layer group lacks current membership evidence."})
			} else if invalid {
				hold(&decisions[i], "cross-workload-layer-withheld", decisions[i].WorkloadID, "", "The shared layer selector withheld retained, native and proposed claims.")
				attribute(&decisions[i], layerParticipants)
			} else if decisions[i].Class == Included {
				selected := selection
				decisions[i].Layer = &selected
			}
		}
		if err := s.holdProjectedDeadlineExtensions(ctx, tx, reads, d, bodies, decisions); err != nil {
			return err
		}
		after := 0
		for _, v := range decisions {
			if v.Class == Unknown || v.Class == Conflicting {
				after++
			}
		}
		if after == before {
			return nil
		}
	}
	return ErrInvalid
}
