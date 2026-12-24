package pkgcatalogue

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
)

// One marked command attempt resolves to the exact installer that its own
// publication reviewed. It is served only while the Mac's rollout decision, its
// applied ignore-all preferences and the approved revision all still stand. The
// last column is the definitions attempt whose files the Mac must still hold.
const hostedPatcherSQL = `
SELECT d.enrolment_id,d.patcher_generation,d.patcher_assignment_id,d.patcher_publication,
       e.device_channel_id,r.id,r.package_sha256,r.package_size,d.bundle_identifier,d.expected_version,i.display_name,files.id
FROM mdm_hosted_package_deliveries h
JOIN mdm_enterprise_application_deliveries d ON d.id=h.delivery_id AND d.definition_delivery_id IS NULL
JOIN mdm_commands cmd ON cmd.command_uuid=d.command_uuid AND cmd.request_type='InstallEnterpriseApplication' AND cmd.raw_payload=$2
JOIN mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=d.enrolment_id AND q.state IN ('queued','in_flight','acknowledged')
JOIN mdm_enrolments e ON e.id=d.enrolment_id AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
JOIN mdm_devices m ON m.device_channel_id=e.device_channel_id AND m.platform='macos' AND m.authentication_generation=d.patcher_generation
JOIN third_party_patcher_enrolment_states s ON s.enrolment_id=e.id AND s.authentication_generation=m.authentication_generation
 AND s.desired_publication=d.patcher_publication AND s.decision_state='eligible' AND s.custody='managed'
 AND s.observed_installation IN ('absent','managed')
JOIN third_party_patcher_profile_publications p ON p.publication=d.patcher_publication AND p.definition_revision_id IS NOT NULL
JOIN mdm_package_catalogue_revisions r ON r.id=p.installer_revision_id AND r.approved_at IS NOT NULL AND r.retired_at IS NULL
 AND (r.package_sha256,r.package_size,r.target_version)=(d.package_sha256,d.package_size,d.expected_version)
JOIN mdm_package_catalogue_items i ON i.id=r.item_id AND i.retired_at IS NULL AND i.target_bundle_identifier=d.bundle_identifier
JOIN LATERAL (
 SELECT a.id FROM mdm_enterprise_application_deliveries a JOIN third_party_patcher_definition_deliveries b ON b.id=a.definition_delivery_id
 WHERE a.enrolment_id=d.enrolment_id AND b.patcher_generation=d.patcher_generation AND b.patcher_assignment_id=d.patcher_assignment_id
  AND b.patcher_publication=d.patcher_publication AND b.definition_revision_id=p.definition_revision_id
 ORDER BY a.requested_at DESC,a.id DESC LIMIT 1
) files ON true
WHERE h.delivery_id=$1 AND public.patcher_ignore_all_applied(d.enrolment_id,d.patcher_generation,d.patcher_publication,d.requested_at)
 AND NOT EXISTS (SELECT 1 FROM mdm_package_catalogue_delivery_attempts a WHERE a.delivery_id=d.id)
 AND NOT EXISTS (SELECT 1 FROM mdm_self_service_fulfilments f WHERE f.delivery_id=d.id)`

// loadHostedPatcher reads a rollout's own delivery of the patcher. The Mac's
// latest reading must still match the review. Its age does not matter to a
// download, which can follow the command by a while; Materialise checks it
// before the command leaves. The package is served from this server's store,
// which fails closed without it, even if it was first admitted from a vendor URL.
func (s *Service) loadHostedPatcher(ctx context.Context, tx pgx.Tx, id uuid.UUID) (hostedDelivery, error) {
	out := hostedDelivery{id: id}
	var files uuid.UUID
	var publication int64
	var channel string
	var digest []byte
	err := tx.QueryRow(ctx, hostedPatcherSQL, id, appinstall.HostedCommandBody()).Scan(
		&out.enrolment, &out.generation, &out.patcherAssignment, &publication, &channel, &out.revision,
		&digest, &out.size, &out.bundle, &out.version, &out.title, &files)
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
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return hostedDelivery{}, ErrNotFound
	} else if err != nil {
		return hostedDelivery{}, err
	}
	reason, generation, err := eligibility(ctx, tx, out.enrolment)
	if err != nil {
		return hostedDelivery{}, err
	}
	if reason != "" || generation != out.generation {
		return hostedDelivery{}, ErrNotFound
	}
	if allowed, err := observation.PatcherConsentTx(ctx, tx, out.patcherAssignment, out.enrolment, publication); err != nil {
		return hostedDelivery{}, err
	} else if !allowed {
		return hostedDelivery{}, ErrNotFound
	}
	// The saved decision above can be older than the Mac's latest inventory.
	if held, err := observation.PatcherHeldTx(ctx, tx, out.enrolment); err != nil {
		return hostedDelivery{}, err
	} else if held {
		return hostedDelivery{}, ErrNotFound
	}
	evidence, err := s.ReadDefinitionFileEvidence(ctx, tx, out.enrolment, files)
	if err != nil {
		return hostedDelivery{}, err
	}
	if !evidence.Packaged {
		return hostedDelivery{}, ErrNotFound
	}
	out.files = &evidence
	out.now, err = s.hostedNow(ctx, tx)
	return out, err
}
