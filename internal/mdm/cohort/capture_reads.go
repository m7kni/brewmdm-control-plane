package cohort

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
)

// captureTarget is one enrolment a capture judges.
type captureTarget struct {
	id    uuid.UUID
	ios   bool
	agent *uuid.UUID
}

type profileRoleTarget struct {
	role       ProfileRole
	generation string
}

type iosTarget struct{ generation, refusal string }

// statusTarget is what targeting takes from a declarative status document.
type statusTarget struct {
	hardware string
	version  *statusVersion
}

// statusVersion is the reported OS version's provenance. Its report must still
// be matched to the target's authentication generation.
type statusVersion struct {
	report           uuid.UUID
	reportID         string
	collected        time.Time
	received         *time.Time
	reportGeneration string
}

type previousHead struct {
	revision string
	source   *string
}

// preflightTarget is what the native validators judge a target by. Either part
// is nil when the enrolment has none.
type preflightTarget struct {
	target *mdmschema.Target
	rights *int64
}

type nativeDeclaration struct {
	assignment, declaration, revision, identifier, kind string
	payload                                             []byte
}

type declarationSource struct {
	declaration *declarative.CohortDeclaration
	refusal     error
}

// captureReads holds the sources of one capture. Every window is read when a
// target first needs it, so a capture reads nothing its request doesn't use.
type captureReads struct {
	roles              *targetWindow[profileRoleTarget]
	ios                *targetWindow[iosTarget]
	routes             *targetWindow[*profiles.RouteInputs]
	facts              *targetWindow[Source]
	status             *targetWindow[statusTarget]
	previous           *targetWindow[map[string]previousHead]
	deviceClaims       *targetWindow[layercompose.CohortClaims]
	groupClaims        *targetWindow[layercompose.CohortClaims]
	preflight          *targetWindow[preflightTarget]
	reservations       *targetWindow[[]reservation]
	nativeDeclarations *targetWindow[[]nativeDeclaration]
	deadlines          *targetWindow[updateenforcement.State]

	declarations map[string]declarationSource
	retained     map[[2]string]bool
}

func (s *Service) newCaptureReads(targets []captureTarget, workloads []Workload, layerGroups []uuid.UUID) *captureReads {
	var all, macs, mobiles, unlinked, agents []uuid.UUID
	seen := map[uuid.UUID]bool{}
	for _, target := range targets {
		all = append(all, target.id)
		if target.ios {
			mobiles = append(mobiles, target.id)
		} else {
			macs = append(macs, target.id)
		}
		if target.agent == nil {
			unlinked = append(unlinked, target.id)
		} else if !seen[*target.agent] {
			seen[*target.agent] = true
			agents = append(agents, *target.agent)
		}
	}
	workloadIDs := make([]uuid.UUID, 0, len(workloads))
	for _, workload := range workloads {
		workloadIDs = append(workloadIDs, uuid.MustParse(workload.ID))
	}
	size := s.readAhead
	return &captureReads{
		roles:  newTargetWindow(size, macs, readProfileRoles),
		ios:    newTargetWindow(size, mobiles, readIOSUpdateTargets),
		routes: newTargetWindow(size, macs, s.readRouteInputs),
		facts:  newTargetWindow(size, agents, readDeviceFactSources),
		status: newTargetWindow(size, unlinked, readStatusTargets),
		previous: newTargetWindow(size, all, func(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]map[string]previousHead, error) {
			return readPreviousHeads(ctx, tx, workloadIDs, ids)
		}),
		deviceClaims: newTargetWindow(size, all, func(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]layercompose.CohortClaims, error) {
			return layercompose.ReadCohortDeviceClaimsTx(ctx, tx, ids, s.limits.Rules, s.limits.ResponseBytes)
		}),
		groupClaims: newTargetWindow(size, layerGroups, func(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]layercompose.CohortClaims, error) {
			return layercompose.ReadCohortGroupClaimsTx(ctx, tx, ids, s.limits.Rules, s.limits.ResponseBytes)
		}),
		preflight:          newTargetWindow(size, all, readPreflightTargets),
		reservations:       newTargetWindow(size, all, s.readRetainedReservations),
		nativeDeclarations: newTargetWindow(size, all, s.readNativeDeclarations),
		deadlines:          newTargetWindow(size, all, readDeadlineStates),
		declarations:       map[string]declarationSource{},
		retained:           map[[2]string]bool{},
	}
}

func readProfileRoles(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]profileRoleTarget, error) {
	lineages, err := mdm.ReadCohortLineagesTx(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]profileRoleTarget, len(lineages))
	for id, lineage := range lineages {
		result[id] = profileRoleTarget{role: profileRole(lineage.CohortLineage), generation: lineage.Generation}
	}
	return result, nil
}

func (s *Service) readRouteInputs(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]*profiles.RouteInputs, error) {
	inputs, err := s.materializer.ProfileRouting.PreviewLayerRouteInputsManyTx(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]*profiles.RouteInputs, len(inputs))
	for id, input := range inputs {
		result[id] = &input
	}
	return result, nil
}

// readDeviceFactSources is keyed by agent endpoint: two enrolments may share one.
func readDeviceFactSources(ctx context.Context, tx pgx.Tx, agents []uuid.UUID) (map[uuid.UUID]Source, error) {
	rows, err := tx.Query(ctx, `SELECT head.device_id,observation.id::text,observation.collected_at,observation.accepted_at FROM device_fact_heads head JOIN device_fact_observations observation ON observation.id=head.observation_id AND observation.device_id=head.device_id WHERE head.device_id=ANY($1::uuid[])`, agents)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[uuid.UUID]Source, len(agents))
	for rows.Next() {
		var agent uuid.UUID
		var source Source
		if err = rows.Scan(&agent, &source.ID, &source.CollectedAt, &source.AcceptedAt); err != nil {
			return nil, err
		}
		result[agent] = source
	}
	return result, rows.Err()
}

func readStatusTargets(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]statusTarget, error) {
	result := make(map[uuid.UUID]statusTarget, len(ids))
	reports := []uuid.UUID{}
	err := statusfacts.VisitEnrolmentsWithAvailability(ctx, tx, ids, func(id uuid.UUID, document statusfacts.DeviceFacts, available bool) error {
		if !available {
			return nil
		}
		var target statusTarget
		for _, item := range document.Items {
			if item.State != "reported" {
				continue
			}
			if item.StatusItem == "device.model.identifier" {
				_ = json.Unmarshal(item.Value, &target.hardware)
			}
			if item.StatusItem == "device.operating-system.version" && item.ReportID != nil && item.ObservedAt != nil {
				report, err := canonicalid.Read(*item.ReportID)
				if err != nil {
					return err
				}
				reports = append(reports, report)
				target.version = &statusVersion{report: report, reportID: *item.ReportID, collected: *item.ObservedAt}
			}
		}
		result[id] = target
		return nil
	})
	if err != nil || len(reports) == 0 {
		return result, err
	}
	rows, err := tx.Query(ctx, `SELECT enrolment_id,id,COALESCE(authentication_generation::text,''),received_at FROM mdm_declaration_status_reports WHERE id=ANY($1::uuid[])`, reports)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var enrolment, report uuid.UUID
		var generation string
		var received time.Time
		if err = rows.Scan(&enrolment, &report, &generation, &received); err != nil {
			return nil, err
		}
		if version := result[enrolment].version; version != nil && version.report == report {
			version.received, version.reportGeneration = &received, generation
		}
	}
	return result, rows.Err()
}

// source attributes the reported version to the target's current generation. A
// report of another generation is refused, never read as missing facts.
func (v statusVersion) source(generation string) (Source, error) {
	if generation == "" {
		return Source{}, ErrUnavailable
	}
	if v.received == nil || v.reportGeneration != generation {
		return Source{}, pgx.ErrNoRows
	}
	source := Source{Kind: "ddm-status", ID: v.reportID, Revision: v.reportID, CollectedAt: v.collected, AcceptedAt: *v.received, AuthenticationGeneration: generation, ReportID: v.reportID}
	// Both stamps are server clocks: the report is received, then its
	// item is applied. Application can follow receipt by clock jitter,
	// and a fact is never collected after the server holds it.
	if source.AcceptedAt.Before(source.CollectedAt) {
		source.AcceptedAt = source.CollectedAt
	}
	return source, nil
}

func readPreviousHeads(ctx context.Context, tx pgx.Tx, workloads, ids []uuid.UUID) (map[uuid.UUID]map[string]previousHead, error) {
	rows, err := tx.Query(ctx, `SELECT head.enrolment_id,head.workload_id::text,r.revision,r.body #>> '{proposal,sourceId}' FROM mdm_cohort_target_heads head JOIN mdm_cohort_desired_revisions r ON r.id=head.effective_revision_id WHERE head.workload_id=ANY($1::uuid[]) AND head.enrolment_id=ANY($2::uuid[]) AND head.desired_present`, workloads, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[uuid.UUID]map[string]previousHead{}
	for rows.Next() {
		var enrolment uuid.UUID
		var workload string
		var head previousHead
		if err = rows.Scan(&enrolment, &workload, &head.revision, &head.source); err != nil {
			return nil, err
		}
		if result[enrolment] == nil {
			result[enrolment] = map[string]previousHead{}
		}
		result[enrolment][workload] = head
	}
	return result, rows.Err()
}

func readPreflightTargets(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]preflightTarget, error) {
	targets, err := validationtarget.ReadMany(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]preflightTarget, len(ids))
	for id, target := range targets {
		result[id] = preflightTarget{target: &target}
	}
	rows, err := tx.Query(ctx, `SELECT enrolment_id,rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=ANY($1::uuid[])`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id uuid.UUID
		var rights int64
		if err = rows.Scan(&id, &rights); err != nil {
			return nil, err
		}
		item := result[id]
		item.rights = &rights
		result[id] = item
	}
	return result, rows.Err()
}

// readRetainedReservations refuses a target over a bound, and a window whose
// bodies would exceed the capture's own byte bound.
func (s *Service) readRetainedReservations(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID][]reservation, error) {
	if err := boundedPerTarget(ctx, tx, `SELECT count(*),COALESCE(sum(pg_column_size(r.body)),0) FROM mdm_cohort_target_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.effective_revision_id WHERE h.enrolment_id=ANY($1::uuid[]) GROUP BY h.enrolment_id`, ids, s.limits.Workloads, s.limits.ResponseBytes); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT h.enrolment_id,to_jsonb(h),r.body,to_jsonb(n) FROM mdm_cohort_target_heads h JOIN mdm_cohort_desired_revisions r ON r.id=h.effective_revision_id LEFT JOIN mdm_cohort_native_receipts n ON n.id=h.native_receipt_id WHERE h.enrolment_id=ANY($1::uuid[]) ORDER BY h.enrolment_id,h.workload_id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[uuid.UUID][]reservation{}
	for rows.Next() {
		var enrolment uuid.UUID
		var h, b, n []byte
		var item reservation
		if err = rows.Scan(&enrolment, &h, &b, &n); err != nil {
			return nil, err
		}
		if json.Unmarshal(h, &item.Head) != nil || json.Unmarshal(b, &item.Body) != nil {
			return nil, ErrUnavailable
		}
		if len(n) > 0 && string(n) != "null" {
			if json.Unmarshal(n, &item.Native) != nil {
				return nil, ErrUnavailable
			}
		}
		result[enrolment] = append(result[enrolment], item)
	}
	return result, rows.Err()
}

// readNativeDeclarations reads the operator's own declaration assignments.
func (s *Service) readNativeDeclarations(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID][]nativeDeclaration, error) {
	if err := boundedPerTarget(ctx, tx, `SELECT count(*),COALESCE(sum(pg_column_size(r.payload)),0) FROM mdm_declaration_assignments a JOIN mdm_declarations decl ON decl.id=a.declaration_id JOIN mdm_declaration_revisions r ON r.id=decl.current_revision_id WHERE a.enrolment_id=ANY($1::uuid[]) AND decl.origin='operator' GROUP BY a.enrolment_id`, ids, s.limits.Rules, s.limits.ResponseBytes); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT a.enrolment_id,a.id::text,decl.id::text,r.id::text,decl.identifier,decl.declaration_type,r.payload FROM mdm_declaration_assignments a JOIN mdm_declarations decl ON decl.id=a.declaration_id JOIN mdm_declaration_revisions r ON r.id=decl.current_revision_id WHERE a.enrolment_id=ANY($1::uuid[]) AND decl.origin='operator' ORDER BY a.enrolment_id,a.id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := map[uuid.UUID][]nativeDeclaration{}
	for rows.Next() {
		var enrolment uuid.UUID
		var item nativeDeclaration
		if err = rows.Scan(&enrolment, &item.assignment, &item.declaration, &item.revision, &item.identifier, &item.kind, &item.payload); err != nil {
			return nil, err
		}
		result[enrolment] = append(result[enrolment], item)
	}
	return result, rows.Err()
}

// boundedPerTarget runs a count and byte sum grouped by target. Each target
// must meet both bounds; the byte bound also covers the window as a whole.
func boundedPerTarget(ctx context.Context, tx pgx.Tx, query string, ids []uuid.UUID, maximumCount, maximumBytes uint64) error {
	rows, err := tx.Query(ctx, query, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	var total uint64
	for rows.Next() {
		var count, bytes uint64
		if err = rows.Scan(&count, &bytes); err != nil {
			return err
		}
		total += bytes
		if count > maximumCount || total > maximumBytes {
			return ErrInvalid
		}
	}
	return rows.Err()
}

func readDeadlineStates(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]updateenforcement.State, error) {
	state, err := updateenforcement.Read(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	result := map[uuid.UUID]updateenforcement.State{}
	for _, policy := range state.Policies {
		id, err := canonicalid.Read(policy.EnrolmentID)
		if err != nil {
			return nil, ErrUnavailable
		}
		target := result[id]
		target.Policies = append(target.Policies, policy)
		result[id] = target
	}
	for _, floor := range state.Floors {
		id, err := canonicalid.Read(floor.EnrolmentID)
		if err != nil {
			return nil, ErrUnavailable
		}
		target := result[id]
		target.Floors = append(target.Floors, floor)
		result[id] = target
	}
	return result, nil
}

// layerEntries is the target's own claims and those of its proven groups.
func (s *Service) layerEntries(ctx context.Context, tx pgx.Tx, reads *captureReads, d *Device, enrolment uuid.UUID, freshGroups []uuid.UUID) error {
	own, err := reads.deviceClaims.get(ctx, tx, enrolment)
	if err != nil {
		return err
	}
	sources := []layercompose.CohortClaims{own}
	for _, group := range freshGroups {
		claims, err := reads.groupClaims.get(ctx, tx, group)
		if err != nil {
			return err
		}
		sources = append(sources, claims)
	}
	d.BaseLayers, d.BaseLayerStatus, err = layercompose.CohortClaimEntriesTx(ctx, tx, enrolment, sources, s.limits.Rules, s.limits.ResponseBytes)
	return err
}

// retainsRevision remembers retainsLibraryRevision's answer, which never
// changes for two given sources.
func (r *captureReads) retainsRevision(ctx context.Context, tx pgx.Tx, prior, next string) (bool, error) {
	key := [2]string{prior, next}
	if retained, ok := r.retained[key]; ok {
		return retained, nil
	}
	retained, err := retainsLibraryRevision(ctx, tx, prior, next)
	if err == nil {
		r.retained[key] = retained
	}
	return retained, err
}

// validateTarget runs the workload's native validator. A refusal holds the
// target; an error ends the capture, because its transaction cannot go on.
func (s *Service) validateTarget(ctx context.Context, tx pgx.Tx, reads *captureReads, body Body, enrolment uuid.UUID, issuedRights int64) (refusal, err error) {
	switch {
	case (body.Proposal.Kind == DeclarationWorkload || body.Proposal.Kind == UpdateWorkload) && s.materializer.Declarations == nil,
		body.Proposal.Kind == AppWorkload && s.materializer.Applications == nil:
		return ErrUnavailable, nil
	}
	item, err := reads.preflight.get(ctx, tx, enrolment)
	if err != nil {
		return nil, err
	}
	if item.target == nil {
		return pgx.ErrNoRows, nil
	}
	target := *item.target
	switch body.Proposal.Kind {
	case ProfileWorkload:
		right, err := mdmschema.RequiredAccessRight("InstallProfile", target)
		if err != nil {
			return err, nil
		}
		if err = mdmschema.CheckAccessRight(issuedRights, right); err != nil {
			return err, nil
		}
		_, err = s.profileValidator.Validate(body.ProfileRaw, target)
		return err, nil
	case DeclarationWorkload, UpdateWorkload:
		source, ok := reads.declarations[body.Proposal.ID]
		if !ok {
			source.declaration, source.refusal = s.materializer.Declarations.ReadCohortDeclarationTx(ctx, tx, uuid.MustParse(body.DeclarationID), uuid.MustParse(body.DeclarationRevisionID))
			if statementFailed(ctx, source.refusal) {
				return nil, source.refusal
			}
			reads.declarations[body.Proposal.ID] = source
		}
		if source.refusal != nil {
			return source.refusal, nil
		}
		refusal = source.declaration.ValidateTargetTx(ctx, tx, enrolment, target)
		if statementFailed(ctx, refusal) {
			return nil, refusal
		}
		return refusal, nil
	case AppWorkload:
		if item.rights == nil {
			return pgx.ErrNoRows, nil
		}
		return s.materializer.Applications.ValidateCohortTarget(target, *item.rights), nil
	}
	return nil, nil
}

func statementFailed(ctx context.Context, err error) bool {
	var database *pgconn.PgError
	return err != nil && (ctx.Err() != nil || errors.As(err, &database))
}
