package cohort

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

type captured struct {
	DeadlineExtensions       []updateenforcement.Extension `json:"deadlineExtensions,omitempty"`
	DeadlineFloors           []updateenforcement.Floor     `json:"deadlineFloors,omitempty"`
	Reservations             []reservation                 `json:"reservations"`
	ProfileLayeringAvailable bool                          `json:"profileLayeringAvailable"`
	ValidUntil               time.Time                     `json:"validUntil"`
	Bodies                   []Body                        `json:"bodies"`
	Decisions                []Decision                    `json:"decisions"`
	Devices                  []Device                      `json:"devices"`
}

func mustJSON(value any) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return raw
}
func byteText(raw []byte) *string {
	if raw == nil {
		return nil
	}
	s := "\\x" + hex.EncodeToString(raw)
	return &s
}

func (s *Service) capture(ctx context.Context, tx pgx.Tx, request Request, now time.Time) (captured, error) {
	return s.captureScope(ctx, tx, request, now, nil)
}

// A draft has no stored source or publication authority. Share the membership,
// evidence and previous-target reads, then stop before composition.
func (s *Service) captureScope(ctx context.Context, tx pgx.Tx, request Request, now time.Time, draft *Draft) (captured, error) {
	out := captured{ProfileLayeringAvailable: s.materializer == nil || s.materializer.Profiles != nil}
	deadlineCapture := &deadlineCapture{}
	ctx = context.WithValue(withEnforcementParser(ctx), deadlineCaptureKey{}, deadlineCapture)
	membershipCache := map[string]cachedGroup{}
	usedBytes := uint64(0)
	workloads := []Workload{}
	for _, p := range request.Workloads {
		if draft != nil {
			p.Revision = "draft"
			workloads = append(workloads, p.Workload)
			out.Bodies = append(out.Bodies, Body{Proposal: p})
			continue
		}
		body, err := s.resolveBody(ctx, tx, p)
		if err != nil {
			return out, err
		}
		body.Proposal.Revision = contentRevision(body)
		usedBytes += uint64(len(mustJSON(body)))
		if usedBytes > s.limits.ResponseBytes {
			return out, ErrInvalid
		}
		workloads = append(workloads, body.Proposal.Workload)
		out.Bodies = append(out.Bodies, body)
	}
	latestRefused := make([]bool, len(out.Bodies))
	for i, body := range out.Bodies {
		if draft != nil {
			break
		}
		refused, err := latestLinkRefused(ctx, tx, body)
		if err != nil {
			return out, err
		}
		if refused && isIOSUpdate(body.Proposal.Workload) {
			return out, ErrInvalid
		}
		latestRefused[i] = refused
	}
	var iosCatalogue *softwareupdate.Catalogue
	var iosCatalogueRead bool
	type offerKey struct{ hardware, target string }
	iosOffers := map[offerKey]bool{}
	var reads *captureReads
	collect := func(d Device) error {
		if draft != nil {
			decision, err := s.draftDecision(ctx, tx, reads, now, d, workloads[0], draft)
			if err != nil {
				return err
			}
			if decision != nil {
				out.Decisions = append(out.Decisions, *decision)
			}
			return nil
		}
		decisions := make([]Decision, len(workloads))
		for i, w := range workloads {
			decisions[i] = evaluate(now, EvaluationLimits{FactsMaxAge: secondsBound(s.limits.FactsMaxAgeSeconds)}, d, w, false)
			if w.Kind == ProfileWorkload {
				decisions[i].ProfileRouteReason = d.ProfileRouteReason
				if d.libraryRetained[w.ID] {
					retainLibraryRevision(&decisions[i])
				}
			}
		}
		for i := range decisions {
			if decisions[i].Class == Included && isIOSUpdate(workloads[i]) {
				if !iosCatalogueRead {
					iosCatalogueRead = true
					catalogue, _, lastError, current, err := readCurrentCatalogue(ctx, tx)
					if err != nil {
						return err
					}
					if lastError == nil && current != nil && *current {
						iosCatalogue = catalogue
					}
				}
				key := offerKey{d.iosUpdateHardware, workloads[i].Revision}
				offered, checked := iosOffers[key]
				if !checked {
					target, err := updateenforcement.Parse(out.Bodies[i].DeclarationPayload)
					offered = err == nil && iosCatalogue != nil && softwareupdate.IOSLatestTargetOffered(*iosCatalogue, now, key.hardware, target)
					iosOffers[key] = offered
				}
				if !offered {
					decisions[i].Class, decisions[i].Delta, decisions[i].DesiredRevision = Unknown, Unchanged, ""
					decisions[i].Reasons = append(decisions[i].Reasons, Reason{"update-target-not-offered", decisions[i].WorkloadID, workloads[i].Revision, "A current catalogue does not offer this target to the device's reported model."})
				}
			}
			// A target that keeps its earlier library revision receives nothing
			// new, so the proposed file is not validated against it.
			if decisions[i].Class == Included && s.materializer != nil && canonicalid.Valid(d.EnrolmentID) && !libraryRevisionRetained(decisions[i]) {
				body := out.Bodies[i]
				preflight, err := s.validateTarget(ctx, tx, reads, body, uuid.MustParse(d.EnrolmentID), d.Profile.issuedRightsMask)
				if err != nil {
					return err
				}
				if preflight != nil {
					decisions[i].Class = Unknown
					decisions[i].Delta = Unchanged
					decisions[i].DesiredRevision = ""
					detail := "The workload's existing target, capability or rights validator refused this target."
					if body.Proposal.Kind == ProfileWorkload && errors.Is(preflight, mdmschema.ErrAccessRightInsufficient) {
						detail = "The enrolment does not grant the right to install configuration profiles."
					}
					decisions[i].Reasons = append(decisions[i].Reasons, Reason{"workload-target-unavailable", decisions[i].WorkloadID, body.Proposal.Revision, detail})
				}
			}
			if latestRefused[i] {
				// The workload belongs to an enforce-latest group link but is not
				// in the shape a prepare builds, or the group is held or stale:
				// no target of it is publishable, whatever its role or groups say.
				decisions[i].Class = Unknown
				decisions[i].Delta = Unchanged
				decisions[i].DesiredRevision = ""
				decisions[i].Reasons = append(decisions[i].Reasons, Reason{"update-latest-link-refused", decisions[i].WorkloadID, out.Bodies[i].Proposal.Revision, "This workload carries an enforce-latest group whose record is held or changed, or it is not the group's own prepared workload."})
			}
			if decisions[i].Kind == ProfileWorkload && !out.ProfileLayeringAvailable {
				item := &decisions[i]
				item.Class = Unknown
				item.DesiredRevision = ""
				item.Delta = Unchanged
				item.Reasons = append(item.Reasons, Reason{"profile-layering-unavailable", item.WorkloadID, "", "The existing profile-layering delivery gate is unavailable."})
			}

		}
		retained := []reservation{}
		if canonicalid.Valid(d.EnrolmentID) {
			held, err := reads.reservations.get(ctx, tx, uuid.MustParse(d.EnrolmentID))
			if err != nil {
				return err
			}
			retained = append(retained, held...)
		}
		usedBytes += uint64(len(mustJSON(retained)))
		if usedBytes > s.limits.ResponseBytes {
			return ErrInvalid
		}
		if err := s.mergeConflicts(ctx, tx, reads, d, out.Bodies, decisions, retained); err != nil {
			return err
		}
		out.DeadlineExtensions = deadlineCapture.required
		out.DeadlineFloors = deadlineCapture.floors
		out.Reservations = append(out.Reservations, retained...)

		for i := range decisions {
			if layer := decisions[i].Layer; layer != nil {
				detached := *layer
				detached.Entries = append([]layering.Selected{}, layer.Entries...)
				detached.CandidateEntries = append([]layering.Selected{}, layer.CandidateEntries...)
				for j := range detached.Entries {
					detached.Entries[j].Value = nil
				}
				for j := range detached.CandidateEntries {
					detached.CandidateEntries[j].Value = nil
				}
				detached.Failure = nil
				decisions[i].Layer = &detached
			}
		}

		// Bound construction incrementally, before multiplying native payloads by
		// a large target universe. The final serialized envelope is checked too.
		usedBytes += uint64(len(mustJSON(decisions))) + uint64(len(mustJSON(d)))
		if usedBytes > s.limits.ResponseBytes {
			return ErrInvalid
		}
		d.Layers = nil
		d.BaseLayers = nil
		out.Devices = append(out.Devices, d)
		out.Decisions = append(out.Decisions, decisions...)
		return nil
	}
	macWorkloads := make([]uuid.UUID, 0, len(request.Workloads))
	mobileWorkloads := make([]uuid.UUID, 0, len(request.Workloads))
	for _, p := range request.Workloads {
		if isIOSUpdate(p.Workload) {
			mobileWorkloads = append(mobileWorkloads, uuid.MustParse(p.ID))
		} else {
			macWorkloads = append(macWorkloads, uuid.MustParse(p.ID))
		}
	}
	rows, err := tx.Query(ctx, `SELECT e.id,d.platform='ios',CASE WHEN d.platform='macos' THEN
 (SELECT c.agent_device_id FROM mdm_agent_device_correlations c WHERE c.device_channel_id=e.device_channel_id AND c.status='verified') END
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 WHERE ($3 AND d.platform='macos' AND e.enrolment_type IN ('device','user-enrollment-device') AND
  (e.enabled AND NOT e.checked_out OR EXISTS(SELECT 1 FROM mdm_agent_device_correlations correlation JOIN managed_endpoints endpoint ON endpoint.id=correlation.agent_device_id WHERE correlation.device_channel_id=e.device_channel_id AND correlation.status='verified' AND endpoint.status='active' AND endpoint.platform='macos') OR EXISTS(SELECT 1 FROM mdm_cohort_target_heads head WHERE head.workload_id=ANY($2::uuid[]) AND head.enrolment_id=e.id)))
 OR (d.platform='ios' AND (EXISTS(SELECT 1 FROM mdm_update_latest_group_links link JOIN mdm_update_latest_group_resolutions record USING(role,group_key) WHERE link.role='ios' AND link.workload_id=ANY($4::uuid[]) AND e.id::text=ANY(record.device_ids))
  OR EXISTS(SELECT 1 FROM mdm_cohort_target_heads head WHERE head.workload_id=ANY($4::uuid[]) AND head.enrolment_id=e.id AND head.desired_present)))
 ORDER BY e.id LIMIT $1`, signedBound(s.limits.Targets)+1, macWorkloads, len(macWorkloads) != 0, mobileWorkloads)
	if err != nil {
		return out, err
	}
	targets := []captureTarget{}
	agents := map[uuid.UUID]bool{}
	for rows.Next() {
		var target captureTarget
		if err = rows.Scan(&target.id, &target.ios, &target.agent); err != nil {
			rows.Close()
			return out, err
		}
		targets = append(targets, target)
		if target.agent != nil {
			agents[*target.agent] = true
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	if uint64(len(targets)) > s.limits.Targets {
		return out, ErrInvalid
	}
	layerGroups := []string{}
	layerGroupIDs := []uuid.UUID{}
	groupRows, err := tx.Query(ctx, `SELECT DISTINCT a.group_id::text FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.selector_kind='group' AND r.state='claim' ORDER BY a.group_id::text LIMIT $1`, signedBound(s.limits.Rules)+1)
	if err != nil {
		return out, err
	}
	for groupRows.Next() {
		var id string
		if err = groupRows.Scan(&id); err != nil {
			groupRows.Close()
			return out, err
		}
		layerGroups = append(layerGroups, id)
		layerGroupIDs = append(layerGroupIDs, uuid.MustParse(id))
	}
	err = groupRows.Err()
	groupRows.Close()
	if err != nil {
		return out, err
	}
	if uint64(len(layerGroups)) > s.limits.Rules {
		return out, ErrUnavailable
	}
	groupBodies := append([]Body{}, out.Bodies...)
	groupBodies = append(groupBodies, Body{Proposal: Proposal{Workload: Workload{IncludeGroups: layerGroups}}})
	var latestSelector latestScopeSelector
	for _, body := range out.Bodies {
		if latestDeclarationScope(body.DeclarationIdentifier) != "" {
			if err = tx.QueryRow(ctx, `SELECT `+latestActiveGroupIDs).Scan(&latestSelector.ids); err != nil {
				return out, err
			}
			break
		}
	}
	reads = s.newCaptureReads(targets, workloads, layerGroupIDs)
	for _, target := range targets {
		d := Device{ID: target.id.String(), EnrolmentID: target.id.String(), Groups: map[string]Membership{}, Previous: map[string]string{}, Layers: map[string][]layering.Entry{}, LayerTarget: layering.Target{Device: target.id.String(), ProfileRoute: "imperative"}}
		if target.ios {
			d.iosUpdate = true
			current, err := reads.ios.get(ctx, tx, target.id)
			if err != nil {
				return out, err
			}
			d.AuthenticationGeneration, d.iosUpdateRefusal = current.generation, current.refusal
		} else {
			current, err := reads.roles.get(ctx, tx, target.id)
			if err != nil {
				return out, err
			}
			d.Profile, d.AuthenticationGeneration = current.role, current.generation
		}
		if !d.Profile.ValidUntil.IsZero() && (out.ValidUntil.IsZero() || d.Profile.ValidUntil.Before(out.ValidUntil)) {
			out.ValidUntil = d.Profile.ValidUntil
		}
		if !target.ios && s.materializer != nil && s.materializer.ProfileRouting != nil {
			inputs, err := reads.routes.get(ctx, tx, target.id)
			if err != nil {
				return out, err
			}
			if inputs != nil {
				decision, err := profiles.SelectRoute(*inputs)
				if err != nil {
					return out, err
				}
				d.ProfileRouteReason = string(decision.Reason)
				if decision.Persistable {
					d.LayerTarget.ProfileRoute = string(decision.Route)
				} else {
					d.LayerTarget.ProfileRoute = ""
				}
			}
		}

		if target.agent != nil {
			// An endpoint with no facts keeps an empty source, which targeting
			// reports as unavailable.
			source, err := reads.facts.get(ctx, tx, *target.agent)
			if err != nil {
				return out, err
			}
			source.Kind = "device-facts"
			source.Revision = source.ID
			d.Facts = append(d.Facts, source)
		} else {
			status, err := reads.status.get(ctx, tx, target.id)
			if err != nil {
				return out, err
			}
			if target.ios {
				d.iosUpdateHardware = status.hardware
			}
			if status.version != nil {
				source, err := status.version.source(d.AuthenticationGeneration)
				if err != nil {
					return out, err
				}
				d.Facts = append(d.Facts, source)
			}
		}
		previousHeads, err := reads.previous.get(ctx, tx, target.id)
		if err != nil {
			return out, err
		}
		for _, body := range out.Bodies {
			if previous, ok := previousHeads[body.Proposal.ID]; ok {
				d.Previous[body.Proposal.ID] = previous.revision
				if draft == nil && body.Proposal.Kind == ProfileWorkload && previous.source != nil && *previous.source != body.Proposal.SourceID {
					retained, err := reads.retainsRevision(ctx, tx, *previous.source, body.Proposal.SourceID)
					if err != nil {
						return out, err
					}
					if retained {
						if d.libraryRetained == nil {
							d.libraryRetained = map[string]bool{}
						}
						d.libraryRetained[body.Proposal.ID] = true
					}
				}
			}
			if draft != nil {
				continue
			}
			entries, err := bodyEntries(body, d.EnrolmentID)
			if err != nil {
				return out, err
			}
			d.Layers[body.Proposal.ID] = entries
		}
		memberBodies := groupBodies
		if target.agent == nil || draft != nil {
			// Workload include and exclude groups only: layer groups are never proven
			// for an agentless target.
			memberBodies = out.Bodies
		}
		if err = s.groupMemberships(ctx, tx, &d, target.id, target.agent, memberBodies, now, membershipCache, &out.ValidUntil); err != nil {
			return out, err
		}
		if draft != nil {
			if err = collect(d); err != nil {
				return out, err
			}
			continue
		}
		if !target.ios {
			if err = s.applyLatestScope(ctx, tx, &latestSelector, &d, target.id, target.agent, out.Bodies, now, &out.ValidUntil); err != nil {
				return out, err
			}
		}
		freshGroups := []uuid.UUID{}
		if !target.ios && target.agent == nil && len(layerGroups) > 0 {
			// Layer-group claims reach a target only through the agent-correlated
			// composition, so an agentless target's layer groups stay unproven and the
			// cohort holds it; agentless verdicts serve workload include and exclude
			// groups only.
			d.GroupTargetUnknown = true
		}
		for _, id := range layerGroups {
			if target.agent == nil {
				break
			}
			membership, ok := d.Groups[id]
			if !ok || membership.Verdict == groups.VerdictUnknown {
				d.GroupTargetUnknown = true
			} else if membership.Verdict == groups.VerdictTrue {
				freshGroups = append(freshGroups, uuid.MustParse(id))
			}
		}
		if err = s.layerEntries(ctx, tx, reads, &d, target.id, freshGroups); err != nil {
			return out, err
		}
		if err = collect(d); err != nil {
			return out, err
		}
	}
	if draft != nil {
		return out, nil
	}
	// Agent endpoints missing an MDM enrollment remain visible unknown targets.
	rows, err = tx.Query(ctx, `SELECT id FROM managed_endpoints WHERE $2 AND status='active' AND platform='macos' ORDER BY id LIMIT $1`, signedBound(s.limits.Targets)+1, len(macWorkloads) != 0)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var id uuid.UUID
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return out, err
		}
		if !agents[id] {
			if err = collect(Device{ID: id.String(), Groups: map[string]Membership{}, Previous: map[string]string{}}); err != nil {
				rows.Close()
				return out, err
			}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	if uint64(len(out.Devices)) > s.limits.Targets {
		return out, ErrInvalid
	}
	sort.Slice(out.Devices, func(i, j int) bool { return out.Devices[i].ID < out.Devices[j].ID })
	sort.Slice(out.Decisions, func(i, j int) bool {
		a, b := out.Decisions[i], out.Decisions[j]
		if a.DeviceID == b.DeviceID {
			return a.WorkloadID < b.WorkloadID
		}
		return a.DeviceID < b.DeviceID
	})

	return out, nil
}

type cachedGroup struct {
	revision string
	verdicts map[uuid.UUID]groups.Verdict
	// agentless holds dynamic verdicts for MDM enrolments with no active agent
	// endpoint, keyed by enrolment id. A static group never selects one.
	agentless map[uuid.UUID]groups.Verdict
	static    bool
	missing   bool
	until     time.Time
	// latest marks an enforce-latest group link (BMC-0404 AC3): the id is not a
	// device group but a stored hardware-group record's link, and its members
	// are that record's current device_ids (enrolment ids). Every other target
	// is a proven nonmember.
	latest  bool
	members map[uuid.UUID]bool
	// stale marks a link whose record is held, whose declaration no longer
	// carries the record's accepted target, or that a workload body uses in any
	// shape other than the one prepare builds: membership is then unknown, so a
	// preview of it is not publishable and a publication of an older preview is
	// refused.
	stale bool
}

// storedGroup is a device group's current definition: its rule, or the member
// endpoints of its current revision when it has none.
type storedGroup struct {
	revision int64
	rule     []byte
	members  []uuid.UUID
}

func readStoredGroups(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[string]storedGroup, error) {
	result := make(map[string]storedGroup, len(ids))
	if len(ids) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT g.id::text,g.current_revision,r.rule FROM device_groups g LEFT JOIN device_group_rules r ON r.group_id=g.id WHERE g.id=ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	static, revisions := []string{}, []int64{}
	for rows.Next() {
		var id string
		var group storedGroup
		if err = rows.Scan(&id, &group.revision, &group.rule); err != nil {
			return nil, err
		}
		if group.rule == nil {
			static = append(static, id)
			revisions = append(revisions, group.revision)
		}
		result[id] = group
	}
	rows.Close()
	if err = rows.Err(); err != nil || len(static) == 0 {
		return result, err
	}
	members, err := tx.Query(ctx, `SELECT m.group_id::text,m.endpoint_id FROM device_group_memberships m JOIN unnest($1::text[],$2::bigint[]) AS definition(group_id,revision) ON m.group_id=definition.group_id::uuid AND m.revision=definition.revision`, static, revisions)
	if err != nil {
		return nil, err
	}
	defer members.Close()
	for members.Next() {
		var id string
		var member uuid.UUID
		if err = members.Scan(&id, &member); err != nil {
			return nil, err
		}
		group := result[id]
		group.members = append(group.members, member)
		result[id] = group
	}
	return result, members.Err()
}

// groupMemberships records the target's verdict for every group a body names. An
// agent-correlated Mac is judged as its endpoint. An enrolment without one is
// judged as an agentless member by its enrolment id; static groups hold only
// endpoints, so for it they stay unknown rather than proving non-membership.
func (s *Service) groupMemberships(ctx context.Context, tx pgx.Tx, d *Device, enrolment uuid.UUID, agent *uuid.UUID, bodies []Body, now time.Time, cache map[string]cachedGroup, until *time.Time) error {
	ids := map[string]bool{}
	for _, body := range bodies {
		for _, id := range append(append([]string{}, body.Proposal.IncludeGroups...), body.Proposal.ExcludeGroups...) {
			ids[id] = true
		}
	}
	unread := []uuid.UUID{}
	for id := range ids {
		if _, loaded := cache[id]; loaded || id == groups.AllMacOSDevices {
			continue
		}
		parsed, err := canonicalid.Read(id)
		if err != nil {
			return ErrInvalid
		}
		unread = append(unread, parsed)
	}
	stored, err := readStoredGroups(ctx, tx, unread)
	if err != nil {
		return err
	}
	for id := range ids {
		if id == groups.AllMacOSDevices {
			// Only the cohort's macOS device enrolment scan can supply this
			// target. Evaluation still requires current enrolment authority and
			// the workload's profile role, exclusions and device exceptions.
			d.Groups[id] = Membership{Verdict: groups.VerdictTrue, Revision: "built-in"}
			continue
		}
		group, loaded := cache[id]
		if !loaded {
			group.verdicts = map[uuid.UUID]groups.Verdict{}
			definition, exists := stored[id]
			if !exists {
				group.missing = true
				var members []string
				var resolution int64
				var declaration *string
				var payload []byte
				var accepted softwareupdate.ResolvedUpdate
				var held bool
				var linkRole, linkWorkload string
				latestErr := tx.QueryRow(ctx, `SELECT r.hold_after_deadline IS NOT NULL,l.role,l.workload_id::text,r.device_ids,i.resolution_revision,l.declaration_id::text,dr.payload::text,r.resolved_os_version,r.resolved_target_build,r.resolved_builds,r.resolved_posting_date,r.resolved_anchor_date,r.resolved_delay_days,r.resolved_release_age_days,r.resolved_local_deadline
 FROM mdm_update_latest_group_links l JOIN mdm_update_latest_group_resolutions r ON r.role=l.role AND r.group_key=l.group_key JOIN mdm_update_latest_intents i ON i.role=l.role
 LEFT JOIN mdm_declarations d ON d.id=l.declaration_id LEFT JOIN mdm_declaration_revisions dr ON dr.id=d.current_revision_id WHERE l.id=$1`, id).Scan(&held, &linkRole, &linkWorkload, &members, &resolution, &declaration, &payload,
					&accepted.ProductVersion, &accepted.TargetBuildVersion, &accepted.Builds, &accepted.PostingDate, &accepted.AnchorDate, &accepted.DelayDays, &accepted.ReleaseAgeDays, &accepted.Deadline)
				if latestErr == nil {
					group.missing, group.latest = false, true
					group.revision = "update-latest/" + strconv.FormatInt(resolution, 10)
					want, wantErr := accepted.Payload()
					// A held record publishes nothing through any preview (D293), and a
					// link is used only in the shape prepare builds: its own workload,
					// an include group of an update workload for the record's role, and
					// the link's declaration carrying the record's accepted target.
					group.stale = held || declaration == nil || wantErr != nil || !samePayload(payload, want)
					for _, body := range bodies {
						if slices.Contains(body.Proposal.ExcludeGroups, id) {
							group.stale = true
						}
						if slices.Contains(body.Proposal.IncludeGroups, id) && (declaration == nil || body.Proposal.Kind != UpdateWorkload || body.DeclarationID != *declaration ||
							body.Proposal.ID != linkWorkload || !slices.Equal(body.Proposal.Roles, softwareupdate.LatestPublicationRoles(linkRole))) {
							group.stale = true
						}
					}
					group.members = make(map[uuid.UUID]bool, len(members))
					for _, member := range members {
						parsed, parseErr := canonicalid.Read(member)
						if parseErr != nil {
							return ErrUnavailable
						}
						group.members[parsed] = true
					}
				} else if !errors.Is(latestErr, pgx.ErrNoRows) {
					return latestErr
				}
			} else {
				group.revision = strconv.FormatInt(definition.revision, 10)
				if definition.rule != nil {
					var rule groups.Rule
					if json.Unmarshal(definition.rule, &rule) != nil {
						return ErrUnavailable
					}
					verdicts, ready, boundary, err := groups.PreviewVerdictsUntilTx(ctx, tx, rule, now, secondsBound(s.limits.FactsMaxAgeSeconds))
					if err != nil {
						return err
					}
					if ready {
						group.verdicts = verdicts
					}
					group.until = boundary
					agentlessVerdicts, agentlessReady, agentlessBoundary, err := groups.PreviewAgentlessVerdictsUntilTx(ctx, tx, rule, now, secondsBound(s.limits.FactsMaxAgeSeconds))
					if err != nil {
						return err
					}
					if agentlessReady {
						group.agentless = agentlessVerdicts
					}
					if !agentlessBoundary.IsZero() && (group.until.IsZero() || agentlessBoundary.Before(group.until)) {
						group.until = agentlessBoundary
					}
					digest := sha256.Sum256(definition.rule)
					group.revision += "/" + hex.EncodeToString(digest[:])
				} else {
					group.static = true
					for _, member := range definition.members {
						group.verdicts[member] = groups.VerdictTrue
					}
				}
			}
			cache[id] = group
		}
		if !group.until.IsZero() && (until.IsZero() || group.until.Before(*until)) {
			*until = group.until
		}
		if group.missing {
			continue
		}
		if group.latest {
			membership := Membership{Revision: group.revision, Verdict: groups.VerdictFalse}
			if group.stale {
				membership.Verdict = groups.VerdictUnknown
			} else if group.members[enrolment] {
				membership.Verdict = groups.VerdictTrue
			}
			d.Groups[id] = membership
			continue
		}
		if agent == nil {
			if group.static {
				// Static groups hold agent endpoints only; leave the target unknown.
				continue
			}
			membership := Membership{Revision: group.revision, Verdict: groups.VerdictUnknown}
			if verdict, ok := group.agentless[enrolment]; ok {
				membership.Verdict = verdict
			}
			d.Groups[id] = membership
			continue
		}
		membership := Membership{Revision: group.revision, Verdict: groups.VerdictUnknown}
		if group.static {
			membership.Verdict = groups.VerdictFalse
		}
		if verdict, ok := group.verdicts[*agent]; ok {
			membership.Verdict = verdict
		}
		d.Groups[id] = membership
	}
	return nil
}

func (s *Service) resolveBody(ctx context.Context, tx pgx.Tx, p Proposal) (Body, error) {
	body := Body{Proposal: p}
	var existingKind string
	kindErr := tx.QueryRow(ctx, `SELECT revision.kind FROM mdm_cohort_desired_heads head JOIN mdm_cohort_desired_revisions revision ON revision.id=head.revision_id WHERE head.workload_id=$1`, p.ID).Scan(&existingKind)
	if kindErr != nil && !errors.Is(kindErr, pgx.ErrNoRows) {
		return body, kindErr
	}
	if kindErr == nil && existingKind != string(p.Kind) {
		return body, ErrInvalid
	}

	switch p.Kind {
	case ProfileWorkload:
		var types []string
		var source string
		if err := tx.QueryRow(ctx, `SELECT raw_profile,payload_types,source FROM mdm_profiles WHERE id=$1 AND archived_at IS NULL`, p.SourceID).Scan(&body.ProfileRaw, &types, &source); err != nil {
			return body, err
		}
		// Device-bound custody documents cannot be turned into fleet templates.
		for _, kind := range types {
			if kind == "com.apple.MCX.FileVault2" || kind == "com.apple.security.FDERecoveryKeyEscrow" || kind == "com.apple.security.pkcs1" || kind == "com.apple.security.pkcs12" || kind == "com.apple.security.scep" || kind == "com.apple.mdm" {
				return body, ErrInvalid
			}
		}
		validated, err := s.profileValidator.ValidateForLayer(body.ProfileRaw)
		if err != nil || validated.ControlsFileVault {
			return body, ErrInvalid
		}
	case DeclarationWorkload, UpdateWorkload:
		var origin string
		err := tx.QueryRow(ctx, `SELECT d.id::text,r.id::text,d.identifier,d.declaration_type,d.declaration_class,r.payload,d.origin FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id AND r.declaration_id=d.id WHERE d.id=$1 AND d.archived_at IS NULL ORDER BY r.created_at DESC,r.id DESC LIMIT 1`, p.SourceID).Scan(&body.DeclarationID, &body.DeclarationRevisionID, &body.DeclarationIdentifier, &body.DeclarationType, &body.DeclarationClass, &body.DeclarationPayload, &origin)
		if err != nil {
			return body, err
		}
		if origin != "operator" {
			return body, ErrInvalid
		}
		if p.Kind == DeclarationWorkload && strings.HasPrefix(body.DeclarationType, "com.apple.configuration.softwareupdate.") {
			return body, ErrInvalid
		}
		if p.Kind == UpdateWorkload && !strings.HasPrefix(body.DeclarationType, "com.apple.configuration.softwareupdate.") {
			return body, ErrInvalid
		}
	case AppWorkload:
		var input appinstall.Input
		var digest []byte
		var chunks []string
		err := tx.QueryRow(ctx, `SELECT package_url,package_sha256,package_size,COALESCE(chunk_size,0),chunk_sha256s,bundle_identifier,expected_version
 FROM mdm_enterprise_application_deliveries WHERE id=$1 AND definition_delivery_id IS NULL`, p.SourceID).Scan(&input.Package.URL, &digest, &input.Package.Size, &input.Package.ChunkSize, &chunks, &input.BundleIdentifier, &input.ExpectedVersion)
		if err != nil {
			return body, err
		}
		if len(digest) != sha256.Size {
			return body, ErrInvalid
		}
		copy(input.Package.SHA256[:], digest)
		for _, chunk := range chunks {
			decoded, err := hex.DecodeString(chunk)
			if err != nil || len(decoded) != sha256.Size {
				return body, ErrInvalid
			}
			var value [sha256.Size]byte
			copy(value[:], decoded)
			input.Package.Chunks = append(input.Package.Chunks, value)
		}
		if input.Package.Validate() != nil {
			return body, ErrInvalid
		}
		body.Application = &input
	default:
		return body, ErrInvalid
	}
	return body, nil
}
func bodyEntries(body Body, enrolment string) ([]layering.Entry, error) {
	if body.Proposal.Kind != ProfileWorkload && body.Proposal.Kind != DeclarationWorkload && body.Proposal.Kind != UpdateWorkload {
		return nil, nil
	}
	identifier := body.DeclarationIdentifier
	authoring := "native-declaration"
	payload := body.DeclarationPayload
	if body.Proposal.Kind == ProfileWorkload {
		validator, err := profiles.NewValidator(len(body.ProfileRaw))
		if err != nil {
			return nil, err
		}
		profile, err := validator.ValidateForLayer(body.ProfileRaw)
		if err != nil {
			return nil, err
		}
		return layercompose.CohortProfileEntries(uuid.MustParse(body.Proposal.ID), uuid.MustParse(body.Proposal.SourceID), uuid.MustParse(enrolment), profile.Raw, profile.ProfileIdentifier, profile.PayloadTypes, profile.RawSHA256[:])
	}
	key, err := layering.CanonicalKey(layering.Setting{Kind: "opaque", Name: identifier, OpaquePayload: payload, AuthoringKind: authoring})
	if err != nil {
		return nil, err
	}
	return []layering.Entry{{Key: key, Candidates: []layering.Candidate{{ID: body.Proposal.ID, Revision: 1, Selector: "device", SelectorID: enrolment, Authoring: authoring, Desired: "present", Value: payload, Identifier: identifier, DeclarationType: body.DeclarationType}}}}, nil
}

// latestLinkRefused reports whether a workload body touches an enforce-latest
// group link (BMC-0404 AC3, D293) in any way other than the one prepare builds:
// the link's own workload id, the link as its only include group, no exclude
// group or exception, exactly the record's role, an update workload whose
// declaration is the link's and carries the record's accepted target, and a
// record that is not held. A body that touches no link and sources no reserved
// declaration is not refused.
func latestLinkRefused(ctx context.Context, tx pgx.Tx, body Body) (bool, error) {
	// D304: a reserved declaration (under the enforce-latest prefix, or one a
	// link references) is the source of its own link's workload only, so no
	// other preview can publish a group's target to another set of devices.
	if body.Proposal.Kind == UpdateWorkload && body.DeclarationID != "" {
		var reserved, own bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declarations WHERE id::text=$1 AND starts_with(identifier,$3)) OR EXISTS(SELECT 1 FROM mdm_update_latest_group_links WHERE declaration_id::text=$1),
 EXISTS(SELECT 1 FROM mdm_update_latest_group_links WHERE declaration_id::text=$1 AND workload_id::text=$2)`, body.DeclarationID, body.Proposal.ID, declarative.CohortUpdateSourcePrefix).Scan(&reserved, &own); err != nil {
			return false, err
		}
		if reserved && !own {
			return true, nil
		}
	}
	groupIDs := append(append([]string{}, body.Proposal.IncludeGroups...), body.Proposal.ExcludeGroups...)
	rows, err := tx.Query(ctx, `SELECT l.id::text,l.workload_id::text,l.role,l.declaration_id::text,r.hold_after_deadline IS NOT NULL,dr.payload::text,
 r.resolved_os_version,r.resolved_target_build,r.resolved_builds,r.resolved_posting_date,r.resolved_anchor_date,r.resolved_delay_days,r.resolved_release_age_days,r.resolved_local_deadline
 FROM mdm_update_latest_group_links l JOIN mdm_update_latest_group_resolutions r ON r.role=l.role AND r.group_key=l.group_key
 LEFT JOIN mdm_declarations d ON d.id=l.declaration_id LEFT JOIN mdm_declaration_revisions dr ON dr.id=d.current_revision_id
 WHERE l.workload_id::text=$1 OR l.id::text=ANY($2::text[])`, body.Proposal.ID, groupIDs)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	found := 0
	refused := false
	for rows.Next() {
		found++
		var id, workload, role string
		var declaration *string
		var held bool
		var payload []byte
		var accepted softwareupdate.ResolvedUpdate
		if err := rows.Scan(&id, &workload, &role, &declaration, &held, &payload, &accepted.ProductVersion, &accepted.TargetBuildVersion, &accepted.Builds,
			&accepted.PostingDate, &accepted.AnchorDate, &accepted.DelayDays, &accepted.ReleaseAgeDays, &accepted.Deadline); err != nil {
			return false, err
		}
		want, wantErr := accepted.Payload()
		if held || declaration == nil || wantErr != nil || !samePayload(payload, want) || body.Proposal.Kind != UpdateWorkload || body.DeclarationID != *declaration ||
			body.Proposal.ID != workload || len(body.Proposal.IncludeGroups) != 1 || body.Proposal.IncludeGroups[0] != id || len(body.Proposal.ExcludeGroups) != 0 ||
			len(body.Proposal.Exceptions) != 0 || !slices.Equal(body.Proposal.Roles, softwareupdate.LatestPublicationRoles(role)) {
			refused = true
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return refused || found > 1 || (isIOSUpdate(body.Proposal.Workload) && found != 1), nil
}
