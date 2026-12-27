package thirdpartypatcher

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

// A stored file observation has exactly one evidence kind. Measured metadata
// carries owner, group and mode for every file. A digest-and-size reading
// carries none of them, and nothing ever fills them in.
const (
	EvidenceFileMetadata = "file-metadata"
	EvidenceDigestSize   = "digest-size"
)

// What a Mac's latest accepted reading shows for one sent package. The patcher
// installs its own helper, so a Mac with every packaged file but no helper is
// ready for the patcher and not yet for any title. Only DefinitionFilesInstalled
// says that all the reviewed files are in place.
const (
	DefinitionFilesUnreported    = "unreported"
	DefinitionFilesIncomplete    = "incomplete"
	DefinitionFilesDifferent     = "different"
	DefinitionFilesHelperPending = "helper-pending"
	DefinitionFilesInstalled     = "installed"
)

// DefinitionEvidenceAge is how long a reading can admit the patcher. It is the
// same limit as for the patcher's own progress reports.
const DefinitionEvidenceAge = observation.DefinitionEvidenceAge

// ObservedFile is one stored entry. Owner, group and mode appear only in
// measured metadata: a digest-and-size entry has no such keys at all.
type ObservedFile struct {
	Path   string `json:"path"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
	UID    *int   `json:"uid,omitempty"`
	GID    *int   `json:"gid,omitempty"`
	Mode   *int   `json:"mode,omitempty"`
}

// Fixed lists the packaged files, then the helper where the review has one.
func (p DefinitionPayload) Fixed() []DefinitionFile {
	files := append(make([]DefinitionFile, 0, len(p.Files)+1), p.Files...)
	if p.Helper.Path != "" {
		files = append(files, p.Helper)
	}
	return files
}

// Compare checks one stored reading against the reviewed files. Presence, size
// and digest decide it. Owner and group are checked where the reading measured
// them and are never required of, or accepted from, a digest-and-size reading.
// packaged reports that every file from the package matches, whatever the
// helper shows: sending the package again cannot repair the helper.
func (p DefinitionPayload) Compare(kind string, raw []byte) (state string, packaged bool) {
	var entries []ObservedFile
	if len(p.Files) == 0 || (kind != EvidenceDigestSize && kind != EvidenceFileMetadata) || json.Unmarshal(raw, &entries) != nil {
		return DefinitionFilesDifferent, false
	}
	reviewed := make(map[string]DefinitionFile, len(p.Files)+1)
	for _, file := range p.Fixed() {
		reviewed[file.Path] = file
	}
	matched, different, helperDifferent := make(map[string]bool, len(entries)), false, false
	for _, entry := range entries {
		want, fixed := reviewed[entry.Path]
		measured := entry.UID != nil && entry.GID != nil && entry.Mode != nil && *entry.UID == 0 && *entry.GID == 0
		bare := entry.UID == nil && entry.GID == nil && entry.Mode == nil
		if fixed && !matched[entry.Path] && entry.Size == want.Size && entry.SHA256 == want.SHA256 &&
			(kind == EvidenceFileMetadata && measured || kind == EvidenceDigestSize && bare) {
			matched[entry.Path] = true
			continue
		}
		if fixed && entry.Path == p.Helper.Path {
			helperDifferent = true
		} else {
			different = true
		}
	}
	packaged = !different
	for _, file := range p.Files {
		packaged = packaged && matched[file.Path]
	}
	switch {
	case different || helperDifferent:
		return DefinitionFilesDifferent, packaged
	case !packaged:
		return DefinitionFilesIncomplete, false
	case len(matched) != len(reviewed):
		return DefinitionFilesHelperPending, true
	}
	return DefinitionFilesInstalled, true
}

// DefinitionEvidenceCurrent reports whether a reading is recent enough to act on.
func DefinitionEvidenceCurrent(observed, now time.Time) bool {
	return !observed.After(now) && !observed.Before(now.Add(-DefinitionEvidenceAge))
}

// showDefinitionFiles adds each Mac's own latest reading for the package last
// sent to its current enrolment, under its current pairing. It shows a fact
// about the disk: consent and rollout are separate columns, and a withdrawn
// Mac can still hold the files.
func showDefinitionFiles(ctx context.Context, tx pgx.Tx, macs []AssignmentMac, now time.Time) error {
	at := make(map[string]int, len(macs))
	ids := make([]string, len(macs))
	for i, mac := range macs {
		at[mac.EnrolmentID], ids[i] = i, mac.EnrolmentID
	}
	rows, err := tx.Query(ctx, `SELECT e.id::text,v.settings->'definitions',o.evidence_kind,o.files,o.observed_at
 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN LATERAL (SELECT a.id,b.patcher_publication,q.sent_at FROM mdm_enterprise_application_deliveries a
  JOIN third_party_patcher_definition_deliveries b ON b.id=a.definition_delivery_id
  JOIN mdm_commands c ON c.command_uuid=a.command_uuid
  JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=a.enrolment_id
  WHERE a.enrolment_id=e.id AND b.patcher_generation=d.authentication_generation AND q.sent_at>=a.requested_at
  ORDER BY q.sent_at DESC,a.id DESC LIMIT 1) latest ON true
 JOIN third_party_patcher_profile_publications p ON p.publication=latest.patcher_publication
 JOIN third_party_patcher_profile_revisions v ON v.revision=p.revision
 LEFT JOIN LATERAL (SELECT f.evidence_kind,f.files,f.observed_at FROM third_party_patcher_file_observations f
  JOIN mdm_agent_device_correlations link ON link.id=f.correlation_id AND link.device_channel_id=e.device_channel_id
   AND link.status='verified' AND link.agent_device_id=f.endpoint_id AND COALESCE(link.authority_epoch,link.id)=f.correlation_epoch
  WHERE f.attempt_id=latest.id AND f.authentication_generation=d.authentication_generation AND f.observed_at>=latest.sent_at
  ORDER BY f.observed_at DESC,f.received_at DESC,f.id DESC LIMIT 1) o ON true
 WHERE e.id=ANY($1::uuid[])`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var review, files []byte
		var kind *string
		var observed *time.Time
		if err := rows.Scan(&id, &review, &kind, &files, &observed); err != nil {
			return err
		}
		mac := &macs[at[id]]
		mac.DefinitionFiles = DefinitionFilesUnreported
		if kind == nil || observed == nil {
			continue
		}
		var reviewed DefinitionPayload
		if err := json.Unmarshal(review, &reviewed); err != nil {
			return err
		}
		mac.DefinitionFiles, _ = reviewed.Compare(*kind, files)
		mac.DefinitionFilesObservedAt, mac.DefinitionFilesCurrent = observed, DefinitionEvidenceCurrent(*observed, now)
	}
	return rows.Err()
}
