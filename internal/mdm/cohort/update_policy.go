package cohort

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

const updateDeclarationPrefix = "com.apple.configuration.softwareupdate."

func isUpdateDeclarationType(kind string) bool {
	return strings.HasPrefix(kind, updateDeclarationPrefix)
}

type updateParticipant struct {
	id, kind string
	payload  []byte
}

// addUpdateResources groups update-policy claimants on one device into
// exclusive resources. Other software update types stay one resource per type.
// Apple allows several enforcement.specific declarations (the supplemental
// path), so enforcements compete only per target (updateenforcement.TargetKey,
// shared with declarative Save and Assign). If any enforcement cannot be read,
// every enforcement on the device forms one resource, so it fails closed.
func addUpdateResources(parser *updateenforcement.Parser, resources map[string][]string, participants []updateParticipant) {
	unreadable := false
	keys := make([]string, len(participants))
	for i, p := range participants {
		keys[i] = "update-policy/" + p.kind
		if p.kind != updateenforcement.DeclarationType {
			continue
		}
		if target, ok := parser.TargetKey(p.payload); ok {
			keys[i] += "/" + target
		} else {
			unreadable = true
		}
	}
	for i, p := range participants {
		key := keys[i]
		if unreadable && p.kind == updateenforcement.DeclarationType {
			key = "update-policy/" + p.kind
		}
		resources[key] = append(resources[key], p.id)
	}
}

// holdUnreadableDeadlineChanges preserves the legacy unreadable-policy guard.
// An unchanged republication is exempt, but replacing an unreadable retained
// enforcement cannot be acknowledged as an exact extension. Readable policies
// are governed by holdProjectedDeadlineExtensions, which also sees native
// companions and the durable per-enrolment/version continuity floor.
func holdUnreadableDeadlineChanges(parser *updateenforcement.Parser, bodies []Body, decisions []Decision, retained []reservation) {
	type effective struct {
		workload, revision string
		policy             *updateenforcement.Enforcement
	}
	var prior []effective
	for _, r := range retained {
		if !r.Head.Present || r.Body.Proposal.Kind != UpdateWorkload || r.Body.DeclarationType != updateenforcement.DeclarationType {
			continue
		}
		before := effective{workload: r.Head.Workload, revision: r.Body.Proposal.Revision}
		if policy, err := parser.Parse(r.Body.DeclarationPayload); err == nil {
			before.policy = &policy
		}
		prior = append(prior, before)
	}
	if len(prior) == 0 {
		return
	}
	// A prior is replaced unless its OS version stays enforced on the device:
	// its workload is withdrawn (Excluded), or included with a body that no
	// longer enforces the prior's OS version (a retarget, or a body that
	// cannot be read). A prior whose workload is absent from the proposal or
	// held stays retained. A revised workload is compared with its own prior;
	// a new workload with every replaced prior (a swap). A prior that stays
	// live is beside the proposal, governed by the update-policy resource.
	replaced := map[string]bool{}
	for j, b := range bodies {
		switch decisions[j].Class {
		case Excluded:
			replaced[b.Proposal.ID] = true
		case Included:
			for _, before := range prior {
				if before.workload != b.Proposal.ID {
					continue
				}
				next, err := parser.Parse(b.DeclarationPayload)
				if b.DeclarationType != updateenforcement.DeclarationType || err != nil || before.policy == nil {
					replaced[b.Proposal.ID] = true
					continue
				}
				if same, err := updateenforcement.CompareVersions(before.policy.TargetOSVersion, next.TargetOSVersion); err != nil || same != 0 {
					replaced[b.Proposal.ID] = true
				}
			}
		}
	}
	for i, body := range bodies {
		if decisions[i].Class != Included || body.Proposal.Kind != UpdateWorkload || body.DeclarationType != updateenforcement.DeclarationType {
			continue
		}
		var next *updateenforcement.Enforcement
		if policy, err := parser.Parse(body.DeclarationPayload); err == nil {
			next = &policy
		}
		// An unchanged republication is already effective and moves nothing.
		// Any other proposal is compared with its own prior (a revision) and
		// with every replaced prior (a swap, including onto the version a
		// withdrawn or retargeted prior enforced). Check compares by OS version,
		// so a replaced prior for another version never holds it.
		unchanged := false
		for _, before := range prior {
			if before.workload == body.Proposal.ID && before.revision == body.Proposal.Revision {
				unchanged = true
			}
		}
		if unchanged {
			continue
		}
		for _, before := range prior {
			if before.workload != body.Proposal.ID && !replaced[before.workload] {
				continue
			}
			switch updateenforcement.Check(before.policy, next) {
			case updateenforcement.Unverifiable:
				hold(&decisions[i], "update-deadline-unverifiable", before.workload, before.revision, "The effective or proposed enforcement has a target OS or device-local deadline that cannot be read, so this change cannot be shown not to extend the effective deadline.")
			default:
				continue
			}
			break
		}
	}
}

// guardNativeUpdateBeside refuses to materialise an update workload beside a
// live assignment of the same software update type, except an enforcement for
// a different target (updateenforcement.Competes). An assignment with no
// current revision or an unreadable payload competes, failing closed.
func guardNativeUpdateBeside(ctx context.Context, tx pgx.Tx, body Body, enrolment string, own any) error {
	rows, err := tx.Query(ctx, `SELECT d.identifier,r.payload FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id LEFT JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE a.enrolment_id=$1 AND d.declaration_type=$2 AND ($3::uuid IS NULL OR a.id<>$3)`, enrolment, body.DeclarationType, own)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var identifier string
		var payload []byte
		if err = rows.Scan(&identifier, &payload); err != nil {
			return err
		}
		if body.DeclarationType != updateenforcement.DeclarationType || competingLatestScopes(latestDeclarationScope(body.DeclarationIdentifier), latestDeclarationScope(identifier)) {
			return ErrConflict
		}
		if competes, _ := updateenforcement.Competes(payload, body.DeclarationPayload); competes {
			return ErrConflict
		}
	}
	return rows.Err()
}
