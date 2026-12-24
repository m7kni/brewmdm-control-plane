package softwareupdate

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

type CampaignEvidenceContext struct {
	Target                  TargetChoice
	Phase                   MemberPhase
	Disposition             *MemberDisposition
	PhaseStartedAt          *time.Time
	ConfigurationIdentifier *string
	TargetLocalDateTime     LocalDateTime
}
type UpdateStatus struct {
	InstallState             Evidence[string]                     `json:"installState"`
	InstallReason            Evidence[statusfacts.InstallReason]  `json:"installReason"`
	PendingVersion           Evidence[statusfacts.PendingVersion] `json:"pendingVersion"`
	FailureReason            Evidence[statusfacts.FailureReason]  `json:"failureReason"`
	OSVersion                Evidence[string]                     `json:"osVersion"`
	BuildVersion             Evidence[string]                     `json:"buildVersion"`
	SupplementalBuildVersion Evidence[string]                     `json:"supplementalBuildVersion"`
	SupplementalExtraVersion Evidence[string]                     `json:"supplementalExtraVersion"`
	Attribution              string                               `json:"attribution"`
	Completion               string                               `json:"completion"`
	Compliance               string                               `json:"compliance"`
}

// ReadDeviceUpdateFactsTx deliberately reads only through the accepted transaction seam.
// Immutable received_at witnesses are fetched by report/enrolment pairs, never by
// projection update time or globally existing report IDs.
func ReadDeviceUpdateFactsTx(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID) (DeviceUpdateFacts, error) {
	if tx == nil || enrolmentID == uuid.Nil {
		return DeviceUpdateFacts{}, errors.New("invalid enrolment facts request")
	}
	document, err := statusfacts.ReadEnrolment(ctx, tx, enrolmentID)
	if err != nil {
		return DeviceUpdateFacts{}, err
	}
	result := DeviceUpdateFacts{EnrolmentID: enrolmentID.String(), DeviceFacts: document, ReportReceivedAt: map[string]time.Time{}}
	ids, err := updateReportIDs(document)
	if err != nil {
		return DeviceUpdateFacts{}, err
	}
	if len(ids) > 0 {
		rows, err := tx.Query(ctx, `SELECT id,received_at FROM mdm_declaration_status_reports WHERE enrolment_id=$1 AND id=ANY($2::uuid[])`, enrolmentID, ids)
		if err != nil {
			return DeviceUpdateFacts{}, err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var at time.Time
			if err := rows.Scan(&id, &at); err != nil {
				return DeviceUpdateFacts{}, err
			}
			result.ReportReceivedAt[id.String()] = at
		}
		if err := rows.Err(); err != nil {
			return DeviceUpdateFacts{}, err
		}
		if len(result.ReportReceivedAt) != len(ids) {
			return DeviceUpdateFacts{}, errors.New("update report provenance unavailable")
		}
	}
	return result, nil
}

func updateReportIDs(document statusfacts.DeviceFacts) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	seen := map[string]bool{}
	for _, item := range document.Items {
		if item.ReportID != nil && !seen[*item.ReportID] {
			id, err := canonicalid.Read(*item.ReportID)
			if err != nil {
				return nil, err
			}
			ids = append(ids, id)
			seen[*item.ReportID] = true
		}
	}
	return ids, nil
}

// ReadLatestDeviceFactsTx loads a window of selected enrolments. A device
// without a current projection has no latest-update evidence. As in
// ReadDeviceUpdateFactsTx, each receipt must belong to that enrolment.
func ReadLatestDeviceFactsTx(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]*DeviceUpdateFacts, error) {
	facts := make(map[uuid.UUID]*DeviceUpdateFacts, len(ids))
	var enrolments, reports []uuid.UUID
	err := statusfacts.VisitEnrolmentsWithAvailability(ctx, tx, ids, func(id uuid.UUID, doc statusfacts.DeviceFacts, available bool) error {
		if !available {
			return nil
		}
		witnesses, err := updateReportIDs(doc)
		if err != nil {
			return err
		}
		facts[id] = &DeviceUpdateFacts{EnrolmentID: id.String(), DeviceFacts: doc, ReportReceivedAt: make(map[string]time.Time, len(witnesses))}
		for _, witness := range witnesses {
			enrolments = append(enrolments, id)
			reports = append(reports, witness)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	found, err := readUpdateReceipts(ctx, tx, facts, enrolments, reports)
	if err != nil {
		return nil, err
	}
	if found != len(reports) {
		return nil, errors.New("update report provenance unavailable")
	}
	return facts, nil
}

// ReadDeviceUpdateFactsManyTx is the preview's repeatable-read counterpart
// to ReadDeviceUpdateFactsTx. Keep unreported devices, omit only the device
// with bad evidence and fail the whole read on a query error.
func ReadDeviceUpdateFactsManyTx(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) (map[uuid.UUID]*DeviceUpdateFacts, error) {
	docs, err := statusfacts.ReadEnrolments(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	facts := make(map[uuid.UUID]*DeviceUpdateFacts, len(docs))
	expected := make(map[uuid.UUID]int)
	var enrolments, reports []uuid.UUID
	for id, doc := range docs {
		if doc.Err != nil {
			continue
		}
		witnesses, err := updateReportIDs(doc.DeviceFacts)
		if err != nil {
			continue
		}
		facts[id] = &DeviceUpdateFacts{EnrolmentID: id.String(), DeviceFacts: doc.DeviceFacts, ReportReceivedAt: make(map[string]time.Time, len(witnesses))}
		for _, witness := range witnesses {
			enrolments = append(enrolments, id)
			reports = append(reports, witness)
			expected[id]++
		}
	}
	if _, err := readUpdateReceipts(ctx, tx, facts, enrolments, reports); err != nil {
		return nil, err
	}
	for id, count := range expected {
		if len(facts[id].ReportReceivedAt) != count {
			delete(facts, id)
		}
	}
	return facts, nil
}

// Both readers require a receipt for the exact enrolment and report pair.
func readUpdateReceipts(ctx context.Context, tx pgx.Tx, facts map[uuid.UUID]*DeviceUpdateFacts, enrolments, reports []uuid.UUID) (int, error) {
	if len(reports) == 0 {
		return 0, nil
	}
	rows, err := tx.Query(ctx, `SELECT r.enrolment_id,r.id,r.received_at
 FROM unnest($1::uuid[], $2::uuid[]) AS wanted(enrolment_id,id)
 JOIN mdm_declaration_status_reports r USING (enrolment_id,id)`, enrolments, reports)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	found := 0
	for rows.Next() {
		var enrolment, report uuid.UUID
		var at time.Time
		if err := rows.Scan(&enrolment, &report, &at); err != nil {
			return 0, err
		}
		facts[enrolment].ReportReceivedAt[report.String()] = at
		found++
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return found, nil
}

func validatedDocument(facts DeviceUpdateFacts) (statusfacts.DeviceFacts, error) {
	if !canonicalid.Valid(facts.EnrolmentID) {
		return statusfacts.DeviceFacts{}, errors.New("invalid update enrolment provenance")
	}
	document, err := statusfacts.Upgrade(facts.DeviceFacts)
	if err != nil {
		return statusfacts.DeviceFacts{}, err
	}
	for _, item := range document.Items {
		if item.State == "reported" && (item.ReportID == nil || facts.ReportReceivedAt[*item.ReportID].IsZero()) {
			return statusfacts.DeviceFacts{}, errors.New("immutable report receipt unavailable")
		}
	}
	return document, nil
}
func exactTarget(facts DeviceUpdateFacts, document statusfacts.DeviceFacts, target TargetChoice) (bool, bool, error) {
	os, err := itemEvidence[string](document, "device.operating-system.version")
	if err != nil {
		return false, false, err
	}
	build, err := itemEvidence[string](document, "device.operating-system.build-version")
	if err != nil {
		return false, false, err
	}
	if os.State != "reported" || build.State != "reported" || os.Value == nil || build.Value == nil {
		return false, false, nil
	}
	cmp, err := compareVersions(*os.Value, target.ProductVersion)
	if err != nil {
		return false, false, err
	}
	if cmp != 0 {
		return false, true, nil
	}
	if target.BuildSelection == "supplemental-build" {
		supplemental, err := itemEvidence[string](document, "device.operating-system.supplemental.build-version")
		if err != nil {
			return false, false, err
		}
		extra, err := itemEvidence[string](document, "device.operating-system.supplemental.extra-version")
		if err != nil {
			return false, false, err
		}
		if supplemental.State != "reported" || extra.State != "reported" || supplemental.Value == nil || extra.Value == nil {
			return false, false, nil
		}
		return *build.Value == *target.PrerequisiteBuild && *supplemental.Value == *target.Build && *extra.Value == *target.ProductVersionExtra, true, nil
	}
	if facts.At.IsZero() || facts.Catalogue.ParserVersion != 1 {
		return false, false, nil
	}
	releases, err := ApplicableReleases(facts.Catalogue, facts, facts.At)
	if err != nil {
		return false, false, nil
	}
	foundAvailable := false
	for _, candidate := range releases {
		r := candidate.Release
		if candidate.Available && r.ProductVersion == target.ProductVersion && r.PrerequisiteBuild == nil {
			foundAvailable = true
			if r.Build == *build.Value {
				return true, true, nil
			}
		}
	}
	return false, foundAvailable, nil
}

// ClassifyMember never establishes execution eligibility. It excludes newer OS
// versions before callers consider enforcement-only capability/bootstrap checks.
func ClassifyMember(facts DeviceUpdateFacts, target TargetChoice) (MemberDisposition, error) {
	if err := target.validate(); err != nil {
		return "", err
	}
	document, err := validatedDocument(facts)
	if err != nil {
		return "", err
	}
	os, err := itemEvidence[string](document, "device.operating-system.version")
	if err != nil {
		return "", err
	}
	if os.State != "reported" || os.Value == nil {
		return "", errors.New("OS version evidence unavailable")
	}
	compliant, _, err := exactTarget(facts, document, target)
	if err != nil {
		return "", err
	}
	if compliant {
		return DispositionCompliant, nil
	}
	cmp, err := compareVersions(*os.Value, target.ProductVersion)
	if err != nil {
		return "", err
	}
	if cmp > 0 {
		return DispositionAlreadyNewer, nil
	}
	if cmp == 0 {
		if target.BuildSelection == "supplemental-build" {
			build, err := itemEvidence[string](document, "device.operating-system.build-version")
			if err != nil {
				return "", err
			}
			if build.State == "reported" && build.Value != nil && *build.Value == *target.PrerequisiteBuild {
				return DispositionEnforced, nil
			}
		}
		return "", errors.New("same-version build ordering unavailable")
	}
	return DispositionEnforced, nil
}

func afterPhase[T any](facts DeviceUpdateFacts, evidence Evidence[T], start *time.Time) bool {
	return start != nil && evidence.State == "reported" && evidence.ReportID != nil && facts.ReportReceivedAt[*evidence.ReportID].After(*start)
}
func BuildUpdateStatus(facts DeviceUpdateFacts, context CampaignEvidenceContext) (UpdateStatus, error) {
	document, err := validatedDocument(facts)
	if err != nil {
		return UpdateStatus{}, err
	}
	var result UpdateStatus
	result.InstallState, err = itemEvidence[string](document, "softwareupdate.install-state")
	if err != nil {
		return UpdateStatus{}, err
	}
	result.InstallReason, err = itemEvidence[statusfacts.InstallReason](document, "softwareupdate.install-reason")
	if err != nil {
		return UpdateStatus{}, err
	}
	result.PendingVersion, err = itemEvidence[statusfacts.PendingVersion](document, "softwareupdate.pending-version")
	if err != nil {
		return UpdateStatus{}, err
	}
	result.FailureReason, err = itemEvidence[statusfacts.FailureReason](document, "softwareupdate.failure-reason")
	if err != nil {
		return UpdateStatus{}, err
	}
	result.OSVersion, err = itemEvidence[string](document, "device.operating-system.version")
	if err != nil {
		return UpdateStatus{}, err
	}
	result.BuildVersion, err = itemEvidence[string](document, "device.operating-system.build-version")
	if err != nil {
		return UpdateStatus{}, err
	}
	result.SupplementalBuildVersion, err = itemEvidence[string](document, "device.operating-system.supplemental.build-version")
	if err != nil {
		return UpdateStatus{}, err
	}
	result.SupplementalExtraVersion, err = itemEvidence[string](document, "device.operating-system.supplemental.extra-version")
	if err != nil {
		return UpdateStatus{}, err
	}
	result.Attribution = "unknown"
	result.Compliance = "unknown"
	result.Completion = "unknown"
	// Enrolment lists have no campaign target; raw typed evidence still renders.
	if context.Target.ProductVersion == "" {
		return result, nil
	}
	if err := context.Target.validate(); err != nil {
		return UpdateStatus{}, err
	}
	exact, known, err := exactTarget(facts, document, context.Target)
	if err != nil {
		return UpdateStatus{}, err
	}
	skipped := context.Disposition != nil && *context.Disposition == DispositionAlreadyNewer
	if known {
		result.Compliance = "not-observed"
		result.Completion = "not-observed"
	}
	if result.OSVersion.State == "reported" && result.OSVersion.Value != nil {
		cmp, err := compareVersions(*result.OSVersion.Value, context.Target.ProductVersion)
		if err != nil {
			return UpdateStatus{}, err
		}
		if cmp > 0 {
			result.Compliance = "already-newer"
			result.Completion = "not-observed"
		}
	}
	if exact && !skipped {
		result.Compliance = "observed-target"
		fresh := afterPhase(facts, result.OSVersion, context.PhaseStartedAt) && afterPhase(facts, result.BuildVersion, context.PhaseStartedAt)
		if context.Target.BuildSelection == "supplemental-build" {
			fresh = fresh && afterPhase(facts, result.SupplementalBuildVersion, context.PhaseStartedAt) && afterPhase(facts, result.SupplementalExtraVersion, context.PhaseStartedAt)
		}
		if context.Phase == PhaseTarget && context.Disposition != nil && *context.Disposition == DispositionEnforced && fresh {
			result.Completion = "observed-target"
		}
	}
	if skipped {
		return result, nil
	}
	reason, pending := result.InstallReason, result.PendingVersion
	if reason.State == "reported" && pending.State == "reported" && reason.Value != nil && pending.Value != nil && context.ConfigurationIdentifier != nil {
		if reason.Value.DeclarationID == nil {
			result.Attribution = "unrelated"
		} else {
			matches := *reason.Value.DeclarationID == *context.ConfigurationIdentifier && pending.Value.OSVersion == context.Target.ProductVersion && pending.Value.TargetLocalDateTime != nil && *pending.Value.TargetLocalDateTime == string(context.TargetLocalDateTime)
			if context.Phase == PhaseBase && context.Target.PrerequisiteBuild != nil {
				matches = matches && pending.Value.BuildVersion == *context.Target.PrerequisiteBuild
			} else if context.Target.Build != nil {
				matches = matches && pending.Value.BuildVersion == *context.Target.Build
			} else {
				available := false
				device, _ := itemEvidence[string](document, "softwareupdate.device-id")
				if device.Value != nil {
					for _, r := range facts.Catalogue.Releases {
						if r.PrerequisiteBuild == nil && r.ProductVersion == context.Target.ProductVersion && r.Build == pending.Value.BuildVersion && releaseAvailable(r, *device.Value, facts.At) {
							available = true
						}
					}
				}
				matches = matches && available
			}
			if !matches {
				result.Attribution = "unrelated"
			} else if afterPhase(facts, reason, context.PhaseStartedAt) && afterPhase(facts, pending, context.PhaseStartedAt) {
				result.Attribution = "matched"
			}
		}
	}
	return result, nil
}
