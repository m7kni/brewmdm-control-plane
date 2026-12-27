package pkgcatalogue

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-protocol/go/definitionfiles"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// definitionReadingRefresh is how old the stored copy of an unchanged reading
// may grow before the next one is stored. It is well inside the age at which a
// reading stops counting.
const definitionReadingRefresh = thirdpartypatcher.DefinitionEvidenceAge / 4

// ReportDefinitionFiles is the reporting kind for the reviewed definition
// files of one sent attempt.
const ReportDefinitionFiles = "definition-files"

// The evidence kinds and states are the patcher's, shared with its console view.
const (
	EvidenceFileMetadata         = thirdpartypatcher.EvidenceFileMetadata
	EvidenceDigestSize           = thirdpartypatcher.EvidenceDigestSize
	DefinitionFilesUnreported    = thirdpartypatcher.DefinitionFilesUnreported
	DefinitionFilesIncomplete    = thirdpartypatcher.DefinitionFilesIncomplete
	DefinitionFilesDifferent     = thirdpartypatcher.DefinitionFilesDifferent
	DefinitionFilesHelperPending = thirdpartypatcher.DefinitionFilesHelperPending
	DefinitionFilesInstalled     = thirdpartypatcher.DefinitionFilesInstalled
)

// DefinitionFileScope authorises one reading of the fixed reviewed locations
// for one sent attempt under the Mac's current pairing. It is not a credential,
// command or approval. A later send, a new pairing epoch, a superseded
// publication or withdrawn consent ends it. IssuedAt is UTC Unix seconds.
type DefinitionFileScope struct {
	ScopeID, ItemID, AttemptID uuid.UUID
	Kind, Root                 string
	Paths                      []string
	IssuedAt                   int64
}

// DefinitionFileReport is one decoded reading of presence, size and digest.
// A file that is not there is left out. The type cannot carry an owner, group
// or mode, so a reader that did not measure them cannot claim them.
type DefinitionFileReport struct {
	SharedReader       bool // explicit on this request, outside the v1 receipt
	ScopeID, AttemptID uuid.UUID
	ObservedAt         time.Time
	Files              []thirdpartypatcher.DefinitionFile
}

// DefinitionFileEvidence is the latest accepted reading under the attempt's
// current scope. Kind and ObservedAt are empty while nothing is reported.
// Packaged says that every file from the package matches its review.
type DefinitionFileEvidence struct {
	State, Kind string
	ObservedAt  *time.Time
	Packaged    bool
}

// AdmitsInstaller reports whether the patcher itself may follow: the packaged
// files match and the Mac read them recently. An acknowledged command, an
// applied profile or an older reading is not enough. A title needs
// DefinitionFilesInstalled as well, because the patcher brings its helper.
func (e DefinitionFileEvidence) AdmitsInstaller(now time.Time) bool {
	return e.Packaged && e.ObservedAt != nil && thirdpartypatcher.DefinitionEvidenceCurrent(*e.ObservedAt, now)
}

// contradicts reports whether the Mac read anything but the reviewed files. No
// reading shows no change.
func (e DefinitionFileEvidence) contradicts() bool {
	return e.ObservedAt != nil && e.State != DefinitionFilesInstalled
}

type definitionScope struct {
	scope    DefinitionFileScope
	delivery uuid.UUID
	sentAt   time.Time
	reviewed thirdpartypatcher.DefinitionPayload
}

// resolveDefinitionScope returns a nil binding unless attempt is this Mac's
// latest sent definitions command and may still fetch its package: the same
// publication, generation, live revision, applied profile and effective
// consent that the hosted reader requires. The binding covers the pairing
// epoch and the send, so neither a new pairing nor a resend can reuse a scope.
func (s *Service) resolveDefinitionScope(ctx context.Context, tx pgx.Tx, d observation.ReportingDevice, attempt uuid.UUID) (definitionScope, []byte, error) {
	var out definitionScope
	var review []byte
	// The attempt must have been sent after it was requested, and no later
	// definitions command for the same item may have been sent to this Mac: the
	// files on disk are those of the latest send, whatever is now desired.
	err := tx.QueryRow(ctx, `SELECT b.id,r.item_id,q.sent_at,v.settings->'definitions'
FROM mdm_enterprise_application_deliveries d
JOIN third_party_patcher_definition_deliveries b ON b.id=d.definition_delivery_id
JOIN third_party_patcher_profile_publications p ON p.publication=b.patcher_publication
JOIN third_party_patcher_profile_revisions v ON v.revision=p.revision
JOIN mdm_package_catalogue_revisions r ON r.id=b.definition_revision_id
JOIN mdm_commands cmd ON cmd.command_uuid=d.command_uuid
JOIN mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=d.enrolment_id
WHERE d.id=$1 AND d.enrolment_id=$2 AND b.patcher_generation=$3
 AND q.sent_at IS NOT NULL AND q.sent_at>=d.requested_at
 AND NOT EXISTS (SELECT 1 FROM mdm_enterprise_application_deliveries later
  JOIN third_party_patcher_definition_deliveries lb ON lb.id=later.definition_delivery_id
  JOIN mdm_package_catalogue_revisions lr ON lr.id=lb.definition_revision_id AND lr.item_id=r.item_id
  JOIN mdm_commands lc ON lc.command_uuid=later.command_uuid
  JOIN mdm_enrolment_queue lq ON lq.command_id=lc.id AND lq.enrolment_id=later.enrolment_id
  WHERE later.enrolment_id=d.enrolment_id AND lb.patcher_generation=b.patcher_generation AND later.id<>d.id
   AND lq.sent_at IS NOT NULL AND (lq.sent_at,later.id)>(q.sent_at,d.id))`, attempt, d.Enrolment, d.Generation).
		Scan(&out.delivery, &out.scope.ItemID, &out.sentAt, &review)
	if errors.Is(err, pgx.ErrNoRows) {
		return definitionScope{}, nil, nil
	}
	if err != nil {
		return definitionScope{}, nil, err
	}
	hosted, err := s.loadHostedDefinition(ctx, tx, attempt)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrObjectUnavailable) {
		return definitionScope{}, nil, nil
	}
	if err != nil {
		return definitionScope{}, nil, err
	}
	var reviewed thirdpartypatcher.DefinitionPayload
	if hosted.enrolment != d.Enrolment || hosted.generation != d.Generation || json.Unmarshal(review, &reviewed) != nil {
		return definitionScope{}, nil, nil
	}
	fixed := reviewed.Fixed()
	slices.SortFunc(fixed, func(a, b thirdpartypatcher.DefinitionFile) int { return cmp.Compare(a.Path, b.Path) })
	out.reviewed, out.scope.Paths = reviewed, make([]string, 0, len(fixed))
	for i, file := range fixed {
		if file.Path == "" || (i > 0 && file.Path == fixed[i-1].Path) {
			return definitionScope{}, nil, nil
		}
		out.scope.Paths = append(out.scope.Paths, file.Path)
	}
	out.scope.AttemptID, out.scope.Kind, out.scope.Root = attempt, ReportDefinitionFiles, reviewed.Root
	binding, err := json.Marshal(struct {
		Kind                                                     string
		Device, Enrolment, Generation, Correlation, PairingEpoch uuid.UUID
		Resolution                                               *uuid.UUID
		Attempt, Delivery, Revision                              uuid.UUID
		SentAt                                                   int64
		Root                                                     string
		Fixed                                                    []thirdpartypatcher.DefinitionFile
	}{ReportDefinitionFiles, d.ID, d.Enrolment, d.Generation, d.Correlation, d.PairingEpoch(), d.PairingResolution(),
		attempt, out.delivery, hosted.revision, out.sentAt.UTC().UnixMicro(), reviewed.Root, fixed})
	if err != nil {
		return definitionScope{}, nil, err
	}
	digest := sha256.Sum256(binding)
	return out, digest[:], nil
}

// readerDefinitionScope gates both issuing scopes and accepting reports.
// An older caller can still read the original publication. Never send it a
// subset of the expanded tree, even if the pairing advertised support before.
func (s *Service) readerDefinitionScope(ctx context.Context, tx pgx.Tx, d observation.ReportingDevice, attempt uuid.UUID, shared bool) (definitionScope, []byte, error) {
	found, binding, err := s.resolveDefinitionScope(ctx, tx, d, attempt)
	if err != nil || binding == nil {
		return definitionScope{}, nil, err
	}
	if !found.reviewed.SameSource(s.legacyDefinitionReader) && !(shared && found.reviewed.SameSource(s.sharedDefinitionReader)) {
		return definitionScope{}, nil, nil
	}
	return found, binding, nil
}

// DefinitionFileScopePage lists a bounded page for the authenticated Mac alone.
type DefinitionFileScopePage struct {
	Scopes    []DefinitionFileScope
	NextAfter *uuid.UUID
}

// ListDefinitionFileScopes issues or reuses the scope for each definitions
// item whose latest sent attempt still stands for the authenticated Mac. A
// queued command, an acknowledgement and an applied profile grant nothing here.
// The cursor orders items that were sent, not grants, so a page can be empty
// and still have a continuation.
//
// These scopes share a table with the app reporting scopes, one row for each
// item. They cannot replace each other's: a definitions item takes no standing
// assignment, its route never changes, and ListAppReportingScopes skips it.
func (s *Service) ListDefinitionFileScopes(ctx context.Context, token endpoint.SessionTokenDigest, after uuid.UUID, shared bool) (DefinitionFileScopePage, error) {
	out := DefinitionFileScopePage{Scopes: []DefinitionFileScope{}}
	err := s.withReportingDevice(ctx, token, func(tx pgx.Tx, d observation.ReportingDevice) error {
		if d.ID == uuid.Nil {
			return nil
		}
		// Even a first, empty page tells the rollout whether it may start.
		if err := observation.RecordDefinitionReader(ctx, tx, d, shared); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (r.item_id) d.id,r.item_id
 FROM mdm_enterprise_application_deliveries d
 JOIN third_party_patcher_definition_deliveries b ON b.id=d.definition_delivery_id
 JOIN mdm_package_catalogue_revisions r ON r.id=b.definition_revision_id
 JOIN mdm_commands cmd ON cmd.command_uuid=d.command_uuid
 JOIN mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=d.enrolment_id
 WHERE d.enrolment_id=$1 AND b.patcher_generation=$2 AND q.sent_at IS NOT NULL AND r.item_id>$3
 ORDER BY r.item_id,q.sent_at DESC,d.id DESC LIMIT $4`, d.Enrolment, d.Generation, after, definitionfiles.DefinitionFilesV1ScopesPerPage+1)
		if err != nil {
			return err
		}
		type sentItem struct{ Attempt, Item uuid.UUID }
		sent, err := pgx.CollectRows(rows, pgx.RowToStructByPos[sentItem])
		if err != nil {
			return err
		}
		if len(sent) > definitionfiles.DefinitionFilesV1ScopesPerPage {
			sent = sent[:definitionfiles.DefinitionFilesV1ScopesPerPage]
			out.NextAfter = &sent[len(sent)-1].Item
		}
		for _, latest := range sent {
			found, binding, err := s.readerDefinitionScope(ctx, tx, d, latest.Attempt, shared)
			if err != nil {
				return err
			}
			if binding == nil {
				continue
			}
			issued := ReportingScope{ItemID: found.scope.ItemID}
			if err := ensureReportingScope(ctx, tx, d.Enrolment, &issued, binding); err != nil {
				return err
			}
			found.scope.ScopeID, found.scope.IssuedAt = issued.ScopeID, issued.IssuedAt
			out.Scopes = append(out.Scopes, found.scope)
		}
		return nil
	})
	return out, err
}

// AcceptDefinitionFileReport stores one digest-and-size reading for the exact
// scope it names. The scope must still resolve to the same sent attempt and
// pairing epoch, every file must be at a fixed reviewed location, and the
// reading must follow both the send and the scope. A Mac clock may run ahead
// within the device facts skew bound. An exact retry, or an unchanged reading
// soon after the stored one, changes nothing. Storing a reading is not a verdict: ReadDefinitionFileEvidence
// decides what it shows.
func (s *Service) AcceptDefinitionFileReport(ctx context.Context, token endpoint.SessionTokenDigest, report DefinitionFileReport) error {
	if report.ScopeID == uuid.Nil || report.AttemptID == uuid.Nil || report.ObservedAt.IsZero() || !validDefinitionReading(report.Files) {
		return ErrInvalid
	}
	observed := report.ObservedAt.UTC().Truncate(time.Microsecond)
	return s.withReportingDevice(ctx, token, func(tx pgx.Tx, d observation.ReportingDevice) error {
		if d.ID == uuid.Nil {
			return ErrReportingScope
		}
		var item uuid.UUID
		var existing []byte
		var issued time.Time
		err := tx.QueryRow(ctx, `SELECT item_id,binding,issued_at FROM mdm_app_reporting WHERE scope_id=$1 AND enrolment_id=$2 FOR UPDATE`,
			report.ScopeID, d.Enrolment).Scan(&item, &existing, &issued)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReportingScope
		}
		if err != nil {
			return err
		}
		found, binding, err := s.readerDefinitionScope(ctx, tx, d, report.AttemptID, report.SharedReader)
		if err != nil {
			return err
		}
		if binding == nil || !bytes.Equal(existing, binding) || found.scope.ItemID != item {
			return ErrReportingScope
		}
		entries, fixed := found.reading(report.Files)
		if !fixed {
			return ErrReportingScope
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if observed.After(now.Add(time.Duration(protocol.DeviceFactsV1MaximumFutureSkewSeconds) * time.Second)) {
			return ErrInvalid
		}
		if observed.Before(found.sentAt) || observed.Before(issued.Truncate(time.Second)) {
			return ErrReportingScope
		}
		canonical, err := json.Marshal(struct {
			Scope, Attempt uuid.UUID
			ObservedAt     int64
			Files          []thirdpartypatcher.ObservedFile
		}{report.ScopeID, report.AttemptID, observed.UnixMicro(), entries})
		if err != nil {
			return err
		}
		digest := sha256.Sum256(canonical)
		// A Mac clock ahead within the bound is stored as of arrival: storage
		// dates no reading after its receipt.
		at := observed
		if at.After(now) {
			at = now
		}
		// The Mac reports every few minutes. An unchanged reading adds nothing
		// until the stored one has aged; a changed one is always kept.
		var repeated bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT evidence_kind=$8 AND files=$9::jsonb AND observed_at>=$10
 FROM third_party_patcher_file_observations
 WHERE attempt_id=$1 AND definition_delivery_id=$2 AND authentication_generation=$3 AND endpoint_id=$4
 AND correlation_id=$5 AND correlation_epoch=$6 AND observed_at>=$7
 ORDER BY observed_at DESC,received_at DESC,id DESC LIMIT 1),false)`,
			report.AttemptID, found.delivery, d.Generation, d.ID, d.Correlation, d.PairingEpoch(), found.sentAt,
			EvidenceDigestSize, entries, at.Add(-definitionReadingRefresh)).Scan(&repeated); err != nil {
			return err
		}
		if repeated {
			return nil
		}
		_, err = tx.Exec(ctx, `INSERT INTO third_party_patcher_file_observations
 (id,definition_delivery_id,attempt_id,authentication_generation,endpoint_id,correlation_id,correlation_epoch,
  report_sha256,observed_at,received_at,complete,files,evidence_kind)
 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT (report_sha256) DO NOTHING`,
			uuid.New(), found.delivery, report.AttemptID, d.Generation, d.ID, d.Correlation, d.PairingEpoch(),
			digest[:], at, now, len(entries) == len(found.scope.Paths), entries, EvidenceDigestSize)
		var refused *pgconn.PgError
		if errors.As(err, &refused) && refused.Code == "23514" {
			return ErrReportingScope // The storage guard saw the pairing or the send change.
		}
		return err
	})
}

// ReadDefinitionFileEvidence reads what the Mac's own latest reading shows for
// one sent attempt. An acknowledged command, a granted scope and an applied
// profile leave it unreported. A reading from an earlier pairing epoch, for a
// replaced attempt or from before the command's latest send does not count.
func (s *Service) ReadDefinitionFileEvidence(ctx context.Context, tx pgx.Tx, enrolment, attempt uuid.UUID) (DefinitionFileEvidence, error) {
	out := DefinitionFileEvidence{State: DefinitionFilesUnreported}
	d, err := observation.ReadReportingDevice(ctx, tx, enrolment)
	if err != nil || d.ID == uuid.Nil {
		return out, err
	}
	found, binding, err := s.resolveDefinitionScope(ctx, tx, d, attempt)
	if err != nil || binding == nil {
		return out, err
	}
	var kind string
	var files []byte
	var observed time.Time
	err = tx.QueryRow(ctx, `SELECT evidence_kind,files,observed_at FROM third_party_patcher_file_observations
 WHERE attempt_id=$1 AND definition_delivery_id=$2 AND authentication_generation=$3 AND endpoint_id=$4
 AND correlation_id=$5 AND correlation_epoch=$6 AND observed_at>=$7 ORDER BY observed_at DESC,received_at DESC,id DESC LIMIT 1`,
		attempt, found.delivery, d.Generation, d.ID, d.Correlation, d.PairingEpoch(), found.sentAt).Scan(&kind, &files, &observed)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.State, out.Packaged = found.reviewed.Compare(kind, files)
	out.Kind, out.ObservedAt = kind, &observed
	return out, nil
}

func validDefinitionReading(files []thirdpartypatcher.DefinitionFile) bool {
	seen := make(map[string]bool, len(files))
	for _, file := range files {
		if file.Path == "" || seen[file.Path] || file.Size < 0 || !lowerHexSHA256(file.SHA256) {
			return false
		}
		seen[file.Path] = true
	}
	return true
}

func lowerHexSHA256(value string) bool {
	if len(value) != 2*sha256.Size {
		return false
	}
	for _, c := range []byte(value) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// reading keeps a report only when every file is at a fixed reviewed location.
func (f definitionScope) reading(files []thirdpartypatcher.DefinitionFile) ([]thirdpartypatcher.ObservedFile, bool) {
	entries := make([]thirdpartypatcher.ObservedFile, 0, len(files))
	for _, file := range files {
		if !slices.Contains(f.scope.Paths, file.Path) {
			return nil, false
		}
		entries = append(entries, thirdpartypatcher.ObservedFile{Path: file.Path, Size: file.Size, SHA256: file.SHA256})
	}
	slices.SortFunc(entries, func(a, b thirdpartypatcher.ObservedFile) int { return cmp.Compare(a.Path, b.Path) })
	return entries, true
}
