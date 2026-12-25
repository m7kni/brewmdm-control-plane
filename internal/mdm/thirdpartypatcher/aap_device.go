package thirdpartypatcher

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// DeviceStatus is what one Mac's device record shows of App Auto-Patch. The
// embedded row is the one the assignment list shows for the same Mac.
type DeviceStatus struct {
	AssignmentMac
	// InstalledRelease names the installed build when it is the reviewed one.
	// Any other build is only known by its number.
	InstalledRelease string        `json:"installedRelease"`
	Titles           []DeviceTitle `json:"titles"`
	// LastReportAt is when the Mac's agent last read App Auto-Patch's own state
	// for a title listed here, nil when it has not.
	LastReportAt *time.Time `json:"lastReportAt"`
}

// DeviceTitle is one title that App Auto-Patch holds on the Mac now.
type DeviceTitle struct {
	ItemID      string `json:"itemId"`
	DisplayName string `json:"displayName"`
	// State is reserved before the title starts, active while it may be updated
	// and stopping until the Mac has gone back to ignoring it.
	State string `json:"state"`
	// PublisherChange says, in plain words, that another team signed the
	// installed app and what to do. Nil when that is not so or not known.
	PublisherChange *string `json:"publisherChange"`
}

// DeviceStatus reads one current Mac enrolment. It needs fleet.read alone, like
// the rest of the device record, and names no assignment or group.
func (s *Service) DeviceStatus(ctx context.Context, session auth.Session, enrolment string) (DeviceStatus, error) {
	if !s.ready(ctx) {
		return DeviceStatus{}, ErrUnavailable
	}
	out := DeviceStatus{Titles: []DeviceTitle{}}
	err := s.readAs(ctx, session, authz.FleetRead, func(tx pgx.Tx, now time.Time) error {
		id, err := canonicalid.Read(enrolment)
		if err != nil {
			return ErrNotFound
		}
		optedIn, err := runtimesettings.AppAutoPatchRolloutOptIn.Get(ctx, runtimesettings.NewStore(s.pool, runtimesettings.Shipped).InTx(tx))
		if err != nil {
			return err
		}
		var state, reason, observed, build string
		var leftBehind bool
		err = tx.QueryRow(ctx, `SELECT coalesce(s.decision_state,''),coalesce(s.refusal_code,''),coalesce(s.observed_installation,''),coalesce(s.observed_installer_version,''),
 e.id IN (`+strings.ReplaceAll(leftBehindSQL, "$3", "$2")+`)
 FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.platform='macos'
 LEFT JOIN third_party_patcher_enrolment_states s ON s.enrolment_id=e.id AND s.authentication_generation=d.authentication_generation
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.enrolment_type='device' AND e.user_channel_id IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=e.device_channel_id)`, id, aaprelease.Pinned().BundleIdentifier).
			Scan(&state, &reason, &observed, &build, &leftBehind)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		covering, err := readLiveAssignments(ctx, tx, coveringSQL, id)
		if err != nil {
			return err
		}
		ids, matches, cache := make([]string, 0, len(covering)), make(map[string]string, len(covering)), make(map[string]AppAutoPatchPreview)
		for _, a := range covering {
			content, err := s.resolveContent(ctx, tx, a, cache)
			if err != nil {
				return err
			}
			if a.Effect == "exclude" {
				content = "excluded"
			}
			ids, matches[a.ID] = append(ids, a.ID), content
		}
		mac := resolveMac(id.String(), ids, matches, optedIn)
		mac.record(state, reason, observed, build, leftBehind)
		macs := []AssignmentMac{mac}
		if err := showRolloutFailures(ctx, tx, macs); err != nil {
			return err
		}
		if err := showDefinitionFiles(ctx, tx, macs, now); err != nil {
			return err
		}
		display, err := inventory.ReadEnrolmentDisplay(ctx, tx, []string{id.String()})
		if err != nil {
			return err
		}
		macs[0].DeviceName = displayMacName(display[id.String()])
		out.AssignmentMac = macs[0]
		if pin := aaprelease.Pinned(); out.InstalledBuild == pin.Build {
			out.InstalledRelease = pin.Version
		}
		return readDeviceTitles(ctx, tx, id, now, &out)
	})
	if err != nil {
		return DeviceStatus{}, err
	}
	return out, nil
}

// readDeviceTitles lists the titles that App Auto-Patch still holds under the
// Mac's current enrolment. A report counts only for the claim it was asked
// under, and its age is the reader's to judge.
func readDeviceTitles(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, now time.Time, out *DeviceStatus) error {
	rows, err := tx.Query(ctx, `SELECT i.id::text,i.display_name,c.state,c.epoch,r.sampled_at FROM third_party_patcher_enrolment_title_claims c
 JOIN mdm_enrolments e ON e.id=c.enrolment_id
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=c.authentication_generation
 JOIN mdm_package_catalogue_items i ON i.id=c.item_id
 LEFT JOIN mdm_app_reporting r ON r.enrolment_id=c.enrolment_id AND r.item_id=c.item_id AND r.issued_at>=c.claimed_at
 WHERE c.enrolment_id=$1 AND c.state<>'released' ORDER BY i.display_name,i.id`, enrolment)
	if err != nil {
		return err
	}
	defer rows.Close()
	var claims []TitleClaim
	for rows.Next() {
		var title DeviceTitle
		var reported *time.Time
		claim := TitleClaim{Enrolment: enrolment}
		if err := rows.Scan(&title.ItemID, &title.DisplayName, &title.State, &claim.Epoch, &reported); err != nil {
			return err
		}
		out.Titles, claims = append(out.Titles, title), append(claims, claim)
		if reported != nil && (out.LastReportAt == nil || reported.After(*out.LastReportAt)) {
			out.LastReportAt = reported
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	changes, err := PublisherChanges(ctx, tx, claims, now)
	if err != nil {
		return err
	}
	for i, claim := range claims {
		if change, ok := changes[claim]; ok {
			explanation := change.Explanation()
			out.Titles[i].PublisherChange = &explanation
		}
	}
	return nil
}
