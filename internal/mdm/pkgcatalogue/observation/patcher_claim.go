package observation

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

// The claim says whose patcher is on a Mac. It is recorded with the Mac's
// rollout state and never worked out again from the queue or an inventory.
const (
	PatcherUnclaimed = "none"
	PatcherAwaited   = "awaiting" // the installer left for the Mac; the app has not been seen
	PatcherOurs      = "ours"
)

// RecoverPatcherClaimTx gives back a claim that was dropped because the short
// version in a Mac's list was read as another build. What it left behind shows
// that: this server's installer of the pinned release, whose own check saw that
// release's short version and has not closed. Every list updates what an open
// check saw, so a later one that showed the app gone or changed ends this; a
// closed check is updated by none. A copy that was on the Mac first was never
// sent an installer. It runs before an answer confirms deliveries, and confirms
// the installer so that this happens once.
func RecoverPatcherClaimTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, inventory []byte) error {
	limits, err := LimitsV1()
	if err != nil {
		return err
	}
	pin := aaprelease.Pinned()
	shown, version := ObserveApplication(inventory, pin.BundleIdentifier, flatpkg.BundleVersionField, limits.ObservedVersionBytes)
	// A list that shows a real build was never misread.
	if shown != "reported" || version != pin.Build || !listsPinnedRelease(inventory) {
		return nil
	}
	_, err = tx.Exec(ctx, `WITH lost AS (
 SELECT s.enrolment_id,d.id FROM third_party_patcher_enrolment_states s
 JOIN mdm_enrolments e ON e.id=s.enrolment_id
 JOIN mdm_devices m ON m.device_channel_id=e.device_channel_id AND m.authentication_generation=s.authentication_generation
 JOIN mdm_enterprise_application_deliveries d ON d.id=s.installer_delivery_id
 WHERE s.enrolment_id=$1 AND s.patcher_claim='none' AND d.expected_version=$2 AND d.observed_version=$3
  AND d.verification_state='acknowledged' FOR UPDATE OF s,d
), confirmed AS (
 UPDATE mdm_enterprise_application_deliveries d SET verification_state='installed',verified_at=clock_timestamp()
 FROM lost WHERE d.id=lost.id RETURNING lost.enrolment_id
)
UPDATE third_party_patcher_enrolment_states s SET patcher_claim='ours',updated_at=clock_timestamp()
FROM confirmed WHERE s.enrolment_id=confirmed.enrolment_id`, enrolment, pin.Build, pin.Version)
	return err
}

func listsPinnedRelease(inventory []byte) bool {
	rows, _ := installedRows(inventory)
	return slices.ContainsFunc(rows, func(row any) bool {
		app, id, refusal := installedRow(row)
		if app == nil || refusal != "" {
			return false
		}
		short, _ := app["ShortVersion"].(string)
		version, _ := app["Version"].(string)
		return aaprelease.ListsRelease(id, short, version)
	})
}

// PatcherEvent is one thing that can change the claim: an install command that
// has just been sent, or a complete app inventory that the Mac has just sent.
type PatcherEvent struct {
	Sent      string
	Inventory []byte
}

// UpdatePatcherClaimTx writes the claim as it follows an enrolment. The
// queue calls it in the transaction that sends the command or settles the
// answer, so nothing is missed between two visits of the rollout, or while
// rollout is turned off.
//
//	event                                  none      awaiting  ours
//	installer sent                         awaiting  awaiting  ours
//	inventory: the installer's build       none      ours      ours
//	inventory: another build               none      none      none
//	inventory: installing or no version    none      awaiting  ours
//	inventory: absent, installer open      none      awaiting  none
//	inventory: absent, installer settled   none      none      none
//	any inventory, installer refused       none      none      as the rows above
//	Authenticate                           none      none      none
//
// RecoverPatcherClaimTx is the one way from none to ours without an installer
// on its way.
//
// The rollout turns the patcher's own updates off, so only an installer changes
// its build. While the next one is on its way, the build of an earlier installer
// from this enrolment is still this server's.
//
// An installer is open until its command is answered and the verification
// window has closed. The Mac acknowledges an install before it downloads it, so
// an inventory taken meanwhile usually does not show the app yet. A parked
// installer had no answer, and the Mac may still have run it.
//
// Authenticate needs no write: a claim counts only for the authentication
// generation it was recorded in. The Mac may have been erased, and nothing says
// so for certain, so a patcher found afterwards is taken for the user's.
func UpdatePatcherClaimTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, event PatcherEvent) error {
	if event.Inventory == nil {
		// The claim follows the installer that was sent, not the last one queued.
		_, err := tx.Exec(ctx, `UPDATE third_party_patcher_enrolment_states s
 SET patcher_claim=CASE s.patcher_claim WHEN 'ours' THEN 'ours' ELSE 'awaiting' END,installer_delivery_id=d.id,updated_at=clock_timestamp()
 FROM mdm_enterprise_application_deliveries d, mdm_enrolments e, mdm_devices m
 WHERE s.enrolment_id=$1 AND d.enrolment_id=s.enrolment_id AND d.command_uuid=$2 AND d.patcher_publication IS NOT NULL AND d.definition_delivery_id IS NULL
  AND e.id=s.enrolment_id AND m.device_channel_id=e.device_channel_id AND m.authentication_generation=s.authentication_generation`, enrolment, event.Sent)
		return err
	}
	var claim, installer, build string
	var builds []string
	err := tx.QueryRow(ctx, `SELECT s.patcher_claim,COALESCE(d.expected_version,''),
 ARRAY(SELECT x.expected_version FROM mdm_enterprise_application_deliveries x JOIN mdm_commands xc ON xc.command_uuid=x.command_uuid
  JOIN mdm_enrolment_queue xq ON xq.command_id=xc.id AND xq.enrolment_id=x.enrolment_id
  WHERE x.enrolment_id=s.enrolment_id AND x.patcher_generation=s.authentication_generation AND x.definition_delivery_id IS NULL
   AND x.expected_version IS NOT NULL AND xq.sent_at IS NOT NULL AND xq.state<>'failed'),
 CASE WHEN q.sent_at IS NULL OR q.state='failed' THEN 'refused'
  WHEN q.state IN ('queued','in_flight') OR d.verification_state='acknowledged' THEN 'open' ELSE 'settled' END
 FROM third_party_patcher_enrolment_states s
 JOIN mdm_enrolments e ON e.id=s.enrolment_id
 JOIN mdm_devices m ON m.device_channel_id=e.device_channel_id AND m.authentication_generation=s.authentication_generation
 LEFT JOIN mdm_enterprise_application_deliveries d ON d.id=s.installer_delivery_id
 LEFT JOIN mdm_commands c ON c.command_uuid=d.command_uuid
 LEFT JOIN mdm_enrolment_queue q ON q.command_id=c.id AND q.enrolment_id=e.id
 WHERE s.enrolment_id=$1 AND s.patcher_claim<>'none' FOR UPDATE OF s`, enrolment).Scan(&claim, &build, &builds, &installer)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	limits, err := LimitsV1()
	if err != nil {
		return err
	}
	shown, version := ObserveApplication(event.Inventory, aaprelease.Pinned().BundleIdentifier, flatpkg.BundleVersionField, limits.ObservedVersionBytes)
	carries := func(build string) bool {
		return shown == "reported" && CompareVersions(version, build, limits) == 0
	}
	next := PatcherUnclaimed
	switch {
	case claim == PatcherOurs:
		if shown == "unknown" || slices.ContainsFunc(builds, carries) {
			return nil
		}
	case installer == "refused":
	case shown == "unknown" || shown == "absent" && installer == "open":
		return nil
	case carries(build):
		next = PatcherOurs
	}
	_, err = tx.Exec(ctx, `UPDATE third_party_patcher_enrolment_states SET patcher_claim=$2,updated_at=clock_timestamp() WHERE enrolment_id=$1`, enrolment, next)
	return err
}
