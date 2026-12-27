package pkgcatalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
)

// One marked command attempt resolves to one immutable definition binding,
// publication and verified files-only revision. Never resolve by digest alone,
// fall back to a newer publication or infer the definition from the installer.
const hostedDefinitionSQL = `
SELECT d.enrolment_id,b.patcher_generation,b.patcher_assignment_id,b.patcher_publication,
       e.device_channel_id,r.id,r.package_sha256,r.package_size,i.installer_identifier,r.installer_version,i.display_name,
       r.definition_files,v.settings->'definitions',p.labels_sha256
FROM mdm_hosted_package_deliveries h
JOIN mdm_enterprise_application_deliveries d ON d.id=h.delivery_id
JOIN third_party_patcher_definition_deliveries b ON b.id=d.definition_delivery_id
 AND (b.enrolment_id,b.patcher_generation,b.patcher_assignment_id,b.patcher_publication)=
     (d.enrolment_id,d.patcher_generation,d.patcher_assignment_id,d.patcher_publication)
JOIN mdm_commands cmd ON cmd.command_uuid=d.command_uuid AND cmd.request_type='InstallEnterpriseApplication' AND cmd.raw_payload=$2
JOIN mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=d.enrolment_id AND q.state IN ('queued','in_flight','acknowledged')
JOIN mdm_enrolments e ON e.id=d.enrolment_id AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
JOIN mdm_devices m ON m.device_channel_id=e.device_channel_id AND m.platform='macos' AND m.authentication_generation=b.patcher_generation
JOIN third_party_patcher_enrolment_states s ON s.enrolment_id=e.id AND s.authentication_generation=m.authentication_generation
 AND s.desired_publication=b.patcher_publication AND s.decision_state='eligible' AND s.custody='managed'
 AND s.observed_installation IN ('absent','managed')
JOIN third_party_patcher_profile_publications p ON p.publication=b.patcher_publication AND p.definition_revision_id=b.definition_revision_id
JOIN third_party_patcher_profile_revisions v ON v.revision=p.revision
JOIN mdm_package_catalogue_revisions r ON r.id=b.definition_revision_id AND r.definition_files IS NOT NULL AND r.target_version IS NULL
 AND r.approved_at IS NOT NULL AND r.retired_at IS NULL AND r.source_url IS NULL
 AND (r.package_sha256,r.package_size)=(d.package_sha256,d.package_size)
JOIN mdm_package_catalogue_items i ON i.id=r.item_id AND i.delivery_route='definitions' AND i.retired_at IS NULL AND i.publisher_team_id=r.signer_team_id
WHERE h.delivery_id=$1 AND NOT EXISTS (SELECT 1 FROM mdm_package_catalogue_delivery_attempts a WHERE a.delivery_id=d.id)
 AND NOT EXISTS (SELECT 1 FROM mdm_self_service_fulfilments f WHERE f.delivery_id=d.id)
 AND (EXISTS (` + appliedDefinitionProfileSQL + `) OR EXISTS (SELECT 1 FROM third_party_patcher_enrolment_title_claims c
  WHERE c.enrolment_id=e.id AND c.authentication_generation=b.patcher_generation AND c.publication=b.patcher_publication
   AND c.installer_delivery_id IS NOT NULL AND c.state IN ('reserved','active','stopping')))`

// Recheck the applied ignore-all profile guard from definition attempt admission
// against the current assignment and the same publication and generation. A
// queued profile or its replacement does not authorise a package download. The
// admission guard compared the times: a Mac that went back to ignore-all after a
// title was stopped holds a later install than its files. While a title is
// claimed the Mac holds that title's preferences instead, and the files that
// were confirmed for the claim must stay readable.
const appliedDefinitionProfileSQL = `
 SELECT 1 FROM mdm_profile_assignments a
 JOIN mdm_profile_intent_receipts intent ON intent.id=a.authority_receipt_id AND intent.assignment_id=a.id
  AND intent.generation=a.generation AND intent.desired_profile_id=a.desired_profile_id
 JOIN mdm_profile_command_ownership o ON o.assignment_id=a.id AND o.generation=a.generation AND o.profile_id=a.desired_profile_id
 JOIN mdm_profile_route_actions x ON x.id=o.action_id AND x.assignment_id=a.id AND x.generation=a.generation
  AND x.profile_id=o.profile_id AND x.action='install' AND x.state='acknowledged'
 JOIN mdm_profiles profile ON profile.id=o.profile_id AND profile.source='patcher_publication'
 JOIN mdm_commands pc ON pc.command_uuid=o.command_uuid AND pc.request_type='InstallProfile'
 JOIN mdm_enrolment_queue pq ON pq.command_id=pc.id AND pq.id=o.queue_id AND pq.enrolment_id=e.id
 JOIN mdm_command_results pr ON pr.queue_id=pq.id AND pr.command_id=pc.id AND pr.enrolment_id=e.id
 JOIN mdm_activation_lock_authentications auth ON auth.device_channel_id=e.device_channel_id
  AND auth.authentication_generation=b.patcher_generation
 WHERE a.enrolment_id=e.id AND a.owner='patcher' AND a.desired_present AND a.effective_profile_id=profile.id
  AND a.transition_state='effective' AND a.effective_route='imperative' AND profile.profile_identifier=a.profile_identifier
  AND intent.authority='patcher_rollout' AND intent.patcher_publication=p.publication AND intent.desired_present
  AND pq.state='acknowledged' AND pq.sent_at>=auth.authenticated_at AND pq.sent_at>=p.published_at AND pq.sent_at>=x.created_at
  AND pr.status='Acknowledged' AND pr.received_at>=pq.sent_at
  AND profile.raw_sha256=p.ignore_all_sha256 AND sha256(profile.raw_profile)=p.ignore_all_sha256`

func (s *Service) loadHostedDefinition(ctx context.Context, tx pgx.Tx, id uuid.UUID) (hostedDelivery, error) {
	out := hostedDelivery{id: id}
	var publication int64
	var channel string
	var digest, files, review, labelsDigest []byte
	// Apple's package manifest uses the installer's identifier and version.
	// These are not app inventory fields and are never written to the attempt.
	err := tx.QueryRow(ctx, hostedDefinitionSQL, id, appinstall.HostedCommandBody()).Scan(
		&out.enrolment, &out.generation, &out.patcherAssignment, &publication, &channel, &out.revision,
		&digest, &out.size, &out.bundle, &out.version, &out.title, &files, &review, &labelsDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return hostedDelivery{}, ErrNotFound
	}
	if err != nil {
		return hostedDelivery{}, err
	}
	if len(digest) != len(out.sha256) {
		return hostedDelivery{}, ErrObjectUnavailable
	}
	copy(out.sha256[:], digest)
	if !definitionSourceMatches(files, review, labelsDigest) {
		return hostedDelivery{}, ErrNotFound
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return hostedDelivery{}, ErrNotFound
	} else if err != nil {
		return hostedDelivery{}, err
	}
	// Keep the existing catalogue rights and live authentication checks. The
	// definition package does not acquire broader delivery authority.
	reason, generation, err := eligibility(ctx, tx, out.enrolment)
	if err != nil {
		return hostedDelivery{}, err
	}
	if reason != "" || generation != out.generation {
		return hostedDelivery{}, ErrNotFound
	}
	// Keep the issued assignment, not any substitute that covers this Mac.
	allowed, err := observation.PatcherConsentTx(ctx, tx, out.patcherAssignment, out.enrolment, publication)
	if err != nil {
		return hostedDelivery{}, err
	}
	if !allowed {
		return hostedDelivery{}, ErrNotFound
	}
	// The saved decision above can be older than the Mac's latest inventory.
	if held, err := observation.PatcherHeldTx(ctx, tx, out.enrolment); err != nil {
		return hostedDelivery{}, err
	} else if held {
		return hostedDelivery{}, ErrNotFound
	}
	out.now, err = s.hostedNow(ctx, tx)
	return out, err
}

// The review's digest covers the source binding, including the helper which is
// delivered separately. Match exactly the reviewed package files to the verified
// revision, not the helper or any claim made by a device. The insert guard
// already checked the revision's file types, ownership and mode metadata.
func definitionSourceMatches(files, review, labelsDigest []byte) bool {
	var reviewed thirdpartypatcher.DefinitionPayload
	var verified []thirdpartypatcher.DefinitionFile
	if json.Unmarshal(review, &reviewed) != nil || json.Unmarshal(files, &verified) != nil || len(verified) == 0 || len(verified) != len(reviewed.Files) {
		return false
	}
	canonical, err := json.Marshal(reviewed)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(canonical)
	if !bytes.Equal(digest[:], labelsDigest) {
		return false
	}
	remaining := make(map[thirdpartypatcher.DefinitionFile]bool, len(reviewed.Files))
	for _, file := range reviewed.Files {
		remaining[file] = true
	}
	for _, file := range verified {
		if !remaining[file] {
			return false
		}
		delete(remaining, file)
	}
	return len(remaining) == 0
}
