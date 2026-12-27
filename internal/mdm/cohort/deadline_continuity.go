package cohort

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

type deadlineCaptureKey struct{}
type enforcementParserKey struct{}

// withEnforcementParser scopes one enforcement parse memo to a capture or a
// publish. A capture inside a publish reuses the publish's memo; nothing
// outlives the operation's context.
func withEnforcementParser(ctx context.Context) context.Context {
	if enforcementParser(ctx) != nil {
		return ctx
	}
	return context.WithValue(ctx, enforcementParserKey{}, updateenforcement.NewParser())
}

// enforcementParser is nil outside an operation scope, which parses afresh.
func enforcementParser(ctx context.Context) *updateenforcement.Parser {
	parser, _ := ctx.Value(enforcementParserKey{}).(*updateenforcement.Parser)
	return parser
}

type deadlineAllowedKey struct{}
type deadlineCapture struct {
	required  []updateenforcement.Extension
	floors    []updateenforcement.Floor
	projected map[string]bool
}

// DeadlinePublicationFingerprint binds approvals to this immutable preview
// transcript and publication options, not to a workload's reusable identity.
func DeadlinePublicationFingerprint(previewID string, digest []byte, override string) string {
	return updateenforcement.Fingerprint(struct {
		PreviewID      string
		SourceDigest   []byte
		OverrideReason string
	}{previewID, digest, override})
}
func sameEnforcement(parser *updateenforcement.Parser, a, b []byte) bool {
	x, ex := parser.Parse(a)
	y, ey := parser.Parse(b)
	return ex == nil && ey == nil && updateenforcement.SameTarget(x, y) && x.TargetLocalDateTime == y.TargetLocalDateTime
}
func samePolicyVersion(parser *updateenforcement.Parser, payload []byte, version string) bool {
	p, err := parser.Parse(payload)
	return err == nil && updateenforcement.NormalizedVersion(p.TargetOSVersion) == version
}
func (s *Service) holdProjectedDeadlineExtensions(ctx context.Context, tx pgx.Tx, reads *captureReads, d Device, bodies []Body, decisions []Decision) error {
	if !canonicalid.Valid(d.EnrolmentID) {
		return nil
	}
	relevant := false
	for _, b := range bodies {
		if b.Proposal.Kind == UpdateWorkload {
			relevant = true
		}
	}
	if !relevant {
		return nil
	}
	before, err := reads.deadlines.get(ctx, tx, uuid.MustParse(d.EnrolmentID))
	if err != nil {
		return err
	}
	if capture, _ := ctx.Value(deadlineCaptureKey{}).(*deadlineCapture); capture != nil {
		for _, f := range before.Floors {
			found := false
			for _, old := range capture.floors {
				if old == f {
					found = true
				}
			}
			if !found {
				capture.floors = append(capture.floors, f)
			}
		}
	}
	next := updateenforcement.State{Policies: append([]updateenforcement.Policy(nil), before.Policies...)}
	for i, b := range bodies {
		if decisions[i].Class != Included && decisions[i].Class != Excluded {
			continue
		}
		source := "cohort/" + b.Proposal.ID
		kept := next.Policies[:0]
		for _, p := range next.Policies {
			if p.Source != source {
				kept = append(kept, p)
			}
		}
		next.Policies = kept
		if decisions[i].Class == Included && b.DeclarationType == updateenforcement.DeclarationType {
			next.Policies = append(next.Policies, updateenforcement.Policy{EnrolmentID: d.EnrolmentID, Source: source, Payload: b.DeclarationPayload})
		}
	}
	parser := enforcementParser(ctx)
	plan, err := parser.Compare(before, next)
	if errors.Is(err, updateenforcement.ErrContinuityUnreadable) {
		for i, b := range bodies {
			if b.Proposal.Kind == UpdateWorkload && decisions[i].Class == Included {
				hold(&decisions[i], "update-deadline-unverifiable", b.Proposal.ID, b.Proposal.Revision, "The effective or proposed update deadline cannot be read.")
			}
		}
		return nil
	}
	if err != nil {
		return err
	}
	allowed, _ := ctx.Value(deadlineAllowedKey{}).([]updateenforcement.Extension)
	capture, _ := ctx.Value(deadlineCaptureKey{}).(*deadlineCapture)
	firstProjection := capture != nil && !capture.projected[d.EnrolmentID]
	if capture != nil {
		if capture.projected == nil {
			capture.projected = map[string]bool{}
		}
		capture.projected[d.EnrolmentID] = true
	}
	for _, extension := range plan.Required {
		// Later passes restore held priors. Those fallback states are not
		// additional extensions the requested mutation asks to authorize.
		if firstProjection {
			capture.required = updateenforcement.AddExtension(capture.required, extension)
		}
		acknowledged := false
		for _, a := range allowed {
			if a == extension {
				acknowledged = true
			}
		}
		if acknowledged {
			continue
		}
		// Prefer holding the revised/new enforcement. If only an unchanged
		// companion would remain, hold the withdrawal/retarget that relaxes it.
		candidates := []int{}
		changed := []int{}
		for i, b := range bodies {
			if b.Proposal.Kind != UpdateWorkload || (decisions[i].Class != Included && decisions[i].Class != Excluded) {
				continue
			}
			var prior *updateenforcement.Policy
			for j := range before.Policies {
				p := &before.Policies[j]
				if p.Source == "cohort/"+b.Proposal.ID {
					prior = p
				}
			}
			unchanged := decisions[i].Class == Included && prior != nil && sameEnforcement(parser, prior.Payload, b.DeclarationPayload)
			if unchanged {
				continue
			}
			touches := samePolicyVersion(parser, b.DeclarationPayload, extension.Version)
			if prior != nil {
				touches = touches || samePolicyVersion(parser, prior.Payload, extension.Version)
			}
			if !touches {
				continue
			}
			changed = append(changed, i)
			if decisions[i].Class == Included && samePolicyVersion(parser, b.DeclarationPayload, extension.Version) {
				candidates = append(candidates, i)
			}
		}
		if len(candidates) == 0 {
			candidates = changed
		}
		for _, i := range candidates {
			hold(&decisions[i], "update-deadline-extended", bodies[i].Proposal.ID, bodies[i].Proposal.Revision, "The effective device-local deadline for target OS "+extension.Version+" is "+extension.Before+"; this mutation would move it to "+extension.After+". An exact Owner or Admin acknowledgement is required.")
		}
	}
	return nil
}

// projectPublishedDeadlineState is the policy state updateenforcement.Read will
// return after publish writes these decisions. Only a decision that writes a
// target head replaces that target's policy for the workload; a held decision
// keeps its prior state. Floors are the retained ones: Commit adds new floors
// only after the post-write read.
func projectPublishedDeadlineState(before updateenforcement.State, bodies []Body, decisions []Decision) updateenforcement.State {
	byWorkload := make(map[string]Body, len(bodies))
	for _, b := range bodies {
		byWorkload[b.Proposal.ID] = b
	}
	replaced := map[string]bool{}
	var written []updateenforcement.Policy
	for _, d := range decisions {
		b, ok := byWorkload[d.WorkloadID]
		if !ok || (d.Class != Included && d.Class != Excluded) || !canonicalid.Valid(d.EnrolmentID) || !canonicalid.Valid(d.AuthenticationGeneration) {
			continue
		}
		source := "cohort/" + d.WorkloadID
		replaced[d.EnrolmentID+"/"+source] = true
		if d.Class == Included && b.DeclarationType == updateenforcement.DeclarationType {
			written = append(written, updateenforcement.Policy{EnrolmentID: d.EnrolmentID, Source: source, Payload: b.DeclarationPayload})
		}
	}
	next := updateenforcement.State{Floors: before.Floors}
	for _, p := range before.Policies {
		if !replaced[p.EnrolmentID+"/"+p.Source] {
			next.Policies = append(next.Policies, p)
		}
	}
	next.Policies = append(next.Policies, written...)
	return next
}

func deadlinePublicationError(err error) error {
	if errors.Is(err, updateenforcement.ErrAcknowledgementForbidden) {
		return errors.Join(ErrForbidden, err)
	}
	if errors.Is(err, updateenforcement.ErrAcknowledgement) || errors.Is(err, updateenforcement.ErrContinuityUnreadable) {
		return errors.Join(ErrConflict, err)
	}
	return err
}

// Only exact deadline holds may be released by deadline acknowledgements.
func deadlineOnlyHold(d Decision) bool {
	if d.Class != Conflicting {
		return false
	}
	for _, r := range d.Reasons {
		if strings.Contains(r.Code, "conflict") || strings.Contains(r.Code, "withheld") || r.Code == "update-deadline-unverifiable" {
			return false
		}
	}
	for _, r := range d.Reasons {
		if r.Code == "update-deadline-extended" {
			return true
		}
	}
	return false
}
