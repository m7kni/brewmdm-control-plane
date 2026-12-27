package thirdpartypatcher

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

// audioAppTeam is the expectedTeamID of the reviewed audacity3 label: the team
// that signs the app inside the disk image. The vendor's installer package is
// signed by another one, audioInstallerTeam.
const audioAppTeam = "6EPAF2X3PR"

// AppTeam is the team that signs the app these reviewed definitions install, or
// empty for definitions this server did not review. It is not part of the
// payload, because a published review keeps the payload as it was.
func (p DefinitionPayload) AppTeam() string {
	audio := audioDefinitions()
	if p.CanonicalLabel == audio.CanonicalLabel && (p.SameSource(audio) || p.SameSource(sharedDefinitions(audio.CanonicalLabel))) {
		return audioAppTeam
	}
	for _, entry := range sharedLabels {
		if p.CanonicalLabel == entry.label && p.SameSource(sharedDefinitions(entry.label)) {
			return entry.team
		}
	}
	return ""
}

// Each claim keeps the label the operator chose, including aliases. Look up
// the fragment the publication selected before comparing the app signature.
func (p DefinitionPayload) claimPublisher(label string) (string, string) {
	if len(p.CanonicalLabels) != 0 {
		p.CanonicalLabel = p.CanonicalLabels[label]
	}
	return p.CanonicalLabel, p.AppTeam()
}

// TitleClaim names one title that App Auto-Patch holds on one Mac.
type TitleClaim struct{ Enrolment, Epoch uuid.UUID }

// PublisherChange says that the installed copy of a title's app is signed by
// another team than its reviewed definitions expect. App Auto-Patch leaves such
// an app out without reporting it.
type PublisherChange struct {
	InstalledTeam, ExpectedTeam string
	// SampledAt is when the Mac read the signature.
	SampledAt time.Time
}

// Explanation tells an administrator what is wrong and what to do.
func (c PublisherChange) Explanation() string {
	return fmt.Sprintf("The publisher changed. The app on this Mac is signed by team %s, but App Auto-Patch expects team %s, so it will not update the app. "+
		"Withdraw the App Auto-Patch assignment or exclude this Mac from it, then assign the app's package from the catalogue to replace the app.", c.InstalledTeam, c.ExpectedTeam)
}

// PublisherChanges finds the active titles whose app another team signed, by
// the Mac's latest reading and under the same scope and age rules as progress.
// A title without such a reading is left out: that is not known, not unchanged.
func PublisherChanges(ctx context.Context, tx pgx.Tx, claims []TitleClaim, now time.Time) (map[TitleClaim]PublisherChange, error) {
	if len(claims) == 0 {
		return nil, nil
	}
	enrolments, epochs := make([]uuid.UUID, len(claims)), make([]uuid.UUID, len(claims))
	for i, claim := range claims {
		enrolments[i], epochs[i] = claim.Enrolment, claim.Epoch
	}
	type reading struct {
		claim       TitleClaim
		change      PublisherChange
		grant       observation.PatcherReportingGrant
		binding     []byte
		definitions []byte
	}
	rows, err := tx.Query(ctx, `SELECT c.enrolment_id,c.epoch,c.item_id,i.target_bundle_identifier,c.catalogue_release,c.expected_target_version,
 c.patcher_label,v.settings->'definitions',r.binding,r.installed_team,r.sampled_at
 FROM unnest($1::uuid[],$2::uuid[]) AS subject(id,epoch)
 JOIN third_party_patcher_enrolment_title_claims c ON c.enrolment_id=subject.id AND c.epoch=subject.epoch AND c.state='active'
 JOIN mdm_package_catalogue_items i ON i.id=c.item_id
 JOIN third_party_patcher_profile_publications p ON p.publication=c.publication AND p.definition_revision_id IS NOT NULL
 JOIN third_party_patcher_profile_revisions v ON v.revision=p.revision
 JOIN mdm_app_reporting r ON r.enrolment_id=c.enrolment_id AND r.item_id=c.item_id
 WHERE c.expected_target_version IS NOT NULL AND r.installed_team IS NOT NULL AND NOT r.ambiguous AND r.sampled_at<=$3 AND r.sampled_at>=$4
 ORDER BY c.enrolment_id,c.item_id`, enrolments, epochs, now, now.Add(-DefinitionEvidenceAge))
	if err != nil {
		return nil, err
	}
	readings, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (reading, error) {
		var r reading
		err := row.Scan(&r.claim.Enrolment, &r.claim.Epoch, &r.grant.ItemID, &r.grant.BundleIdentifier, &r.grant.Release, &r.grant.TargetVersion,
			&r.grant.Label, &r.definitions, &r.binding, &r.change.InstalledTeam, &r.change.SampledAt)
		r.grant.Epoch = r.claim.Epoch
		return r, err
	})
	if err != nil {
		return nil, err
	}
	changes := make(map[TitleClaim]PublisherChange)
	for _, r := range readings {
		var reviewed DefinitionPayload
		if err := json.Unmarshal(r.definitions, &reviewed); err != nil {
			return nil, err
		}
		r.grant.Label, r.change.ExpectedTeam = reviewed.claimPublisher(r.grant.Label)
		if r.change.ExpectedTeam == "" || r.change.ExpectedTeam == r.change.InstalledTeam {
			continue
		}
		current, err := observation.ReportsPatcherTitle(ctx, tx, r.claim.Enrolment, r.grant, r.binding)
		if err != nil {
			return nil, err
		}
		if current {
			changes[r.claim] = r.change
		}
	}
	return changes, nil
}
