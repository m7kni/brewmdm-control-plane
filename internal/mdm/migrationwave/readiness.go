package migrationwave

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
)

// ReadinessStatus is how much a readiness item stands in the way.
type ReadinessStatus string

// The statuses. A blocker stops devices moving; a warning does not.
const (
	StatusOK      ReadinessStatus = "ok"
	StatusWarning ReadinessStatus = "warning"
	StatusBlocker ReadinessStatus = "blocker"
)

// ReadinessStatuses lists the closed vocabulary for the API description.
func ReadinessStatuses() []ReadinessStatus {
	return []ReadinessStatus{StatusOK, StatusWarning, StatusBlocker}
}

// ReadinessItemName names one thing a move depends on. The set is closed.
type ReadinessItemName string

// The items, in the order they are returned.
const (
	ItemAppleBusiness     ReadinessItemName = "apple-business"
	ItemEnrolmentToken    ReadinessItemName = "automated-enrolment-token" // #nosec G101 -- an item name, not a credential.
	ItemPushCertificate   ReadinessItemName = "push-certificate"
	ItemEnrolmentProfile  ReadinessItemName = "enrolment-profile"
	ItemAppsAndBooksToken ReadinessItemName = "apps-and-books"
)

// ReadinessItemNames lists the closed vocabulary for the API description.
func ReadinessItemNames() []ReadinessItemName {
	return []ReadinessItemName{ItemAppleBusiness, ItemEnrolmentToken, ItemPushCertificate, ItemEnrolmentProfile, ItemAppsAndBooksToken}
}

// ReadinessCause says what is wrong with an item. The set is closed.
type ReadinessCause string

// The causes.
const (
	CauseNotConnected       ReadinessCause = "not-connected"
	CauseNeverRead          ReadinessCause = "never-read"
	CauseReadStale          ReadinessCause = "read-stale"
	CauseMissing            ReadinessCause = "missing"
	CauseExpired            ReadinessCause = "expired"
	CauseExpiresSoon        ReadinessCause = "expires-soon"
	CauseProfileMissing     ReadinessCause = "profile-missing"
	CauseProfileDoesNotHold ReadinessCause = "profile-does-not-hold"
)

// ReadinessCauses lists the closed vocabulary for the API description.
func ReadinessCauses() []ReadinessCause {
	return []ReadinessCause{CauseNotConnected, CauseNeverRead, CauseReadStale, CauseMissing, CauseExpired, CauseExpiresSoon, CauseProfileMissing, CauseProfileDoesNotHold}
}

// ReadinessItem is the state of one thing a move depends on. ObservedAt is
// the last complete read from Apple behind it, where there is one. Platform is
// set for an enrolment profile: macos, ios or ipados.
type ReadinessItem struct {
	Item       ReadinessItemName `json:"item"`
	Platform   *string           `json:"platform"`
	Status     ReadinessStatus   `json:"status"`
	Cause      *ReadinessCause   `json:"cause"`
	ObservedAt *time.Time        `json:"observedAt"`
}

// ObstacleCount is how many devices share a schedule obstacle.
type ObstacleCount struct {
	Obstacle ScheduleObstacle `json:"obstacle"`
	Count    int              `json:"count"`
}

// Schedulable counts the devices that have not moved by whether Apple can be
// asked now for one kind of request about them.
type Schedulable struct {
	Available   int             `json:"available"`
	Unavailable int             `json:"unavailable"`
	Obstacles   []ObstacleCount `json:"obstacles"`
}

// Readiness is what stands between a wave and moving its devices. Schedulable
// counts the devices a new migration deadline can be set for, and Manageable
// those whose pending migration can be rescheduled or cancelled. ServerID is the
// Apple Business service they move to, nil when it is not connected.
type Readiness struct {
	Items       []ReadinessItem `json:"items"`
	Schedulable Schedulable     `json:"schedulable"`
	Manageable  Schedulable     `json:"manageable"`
	ServerID    *string         `json:"serverId"`
}

func item(name ReadinessItemName, status ReadinessStatus, cause ReadinessCause, observedAt *time.Time) ReadinessItem {
	result := ReadinessItem{Item: name, Status: status, ObservedAt: observedAt}
	if cause != "" {
		result.Cause = &cause
	}
	return result
}

// readiness checks everything a wave's remaining devices need, from the same
// snapshot as their status.
func (s *Service) readiness(ctx context.Context, tx pgx.Tx, shot *snapshot) (Readiness, error) {
	now, stale := shot.source.now, time.Duration(s.limits.AppleReadStaleHours)*time.Hour
	var synced, push, licences *time.Time
	if err := tx.QueryRow(ctx, `SELECT (SELECT max(sync_completed_at) FROM mdm_ade_sync_receipts WHERE server_id=$1),
  (SELECT expires_at FROM mdm_instance_credentials WHERE credential_kind='push-certificate'),
  (SELECT max(r.expires_at) FROM mdm_apps_books_custody_heads h JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version AND r.unit_id=h.unit_id WHERE NOT h.quarantined AND r.kind='runtime-token')`, shot.adeServer).Scan(&synced, &push, &licences); err != nil {
		return Readiness{}, err
	}
	result := Readiness{Items: []ReadinessItem{
		appleBusinessItem(shot, stale),
		enrolmentTokenItem(shot, synced, stale),
		credentialItem(ItemPushCertificate, push, now, StatusBlocker, CauseMissing),
	}}
	profiles, err := readProfiles(ctx, tx, shot.adeServer)
	if err != nil {
		return Readiness{}, err
	}
	result.Items = append(result.Items, profileItems(shot, profiles)...)
	// Without a content token devices still move; their purchased apps do not follow.
	result.Items = append(result.Items, credentialItem(ItemAppsAndBooksToken, licences, now, StatusWarning, CauseNotConnected))
	result.Schedulable, result.Manageable = available(shot, scheduleObstacle), available(shot, manageObstacle)
	if shot.source.connected {
		result.ServerID = &s.apple.ServerID
	}
	return result, nil
}

func appleBusinessItem(shot *snapshot, stale time.Duration) ReadinessItem {
	switch {
	case !shot.source.connected:
		return item(ItemAppleBusiness, StatusBlocker, CauseNotConnected, shot.listingAt)
	case shot.listingAt == nil:
		return item(ItemAppleBusiness, StatusBlocker, CauseNeverRead, nil)
	case shot.source.now.Sub(*shot.listingAt) > stale:
		return item(ItemAppleBusiness, StatusWarning, CauseReadStale, shot.listingAt)
	default:
		return item(ItemAppleBusiness, StatusOK, "", shot.listingAt)
	}
}

func enrolmentTokenItem(shot *snapshot, synced *time.Time, stale time.Duration) ReadinessItem {
	if shot.adeServer == "" {
		return item(ItemEnrolmentToken, StatusBlocker, CauseMissing, nil)
	}
	result := item(ItemEnrolmentToken, StatusOK, "", synced)
	if shot.adeTokenExpires != nil {
		result = credentialItem(ItemEnrolmentToken, shot.adeTokenExpires, shot.source.now, StatusBlocker, CauseMissing)
		result.ObservedAt = synced
	}
	switch {
	case result.Status == StatusBlocker:
		return result
	case synced == nil:
		return item(ItemEnrolmentToken, StatusBlocker, CauseNeverRead, nil)
	case shot.source.now.Sub(*synced) > stale:
		return item(ItemEnrolmentToken, StatusWarning, CauseReadStale, synced)
	default:
		return result
	}
}

// credentialItem places a credential's expiry on the shared alarm schedule.
// absent is the cause when there is none, and worst the status then and once
// it has expired.
func credentialItem(name ReadinessItemName, expiresAt *time.Time, now time.Time, worst ReadinessStatus, absent ReadinessCause) ReadinessItem {
	if expiresAt == nil {
		return item(name, worst, absent, nil)
	}
	window, due := credentialalarm.WindowAt(now, *expiresAt)
	switch {
	case !due:
		return item(name, StatusOK, "", nil)
	case window == credentialalarm.WindowExpired:
		return item(name, worst, CauseExpired, nil)
	default:
		return item(name, StatusWarning, CauseExpiresSoon, nil)
	}
}

// profiles are this service's enrolment profiles: whether each holds a device
// at Setup Assistant until its settings arrive, and each platform's default.
type profiles struct {
	holds    map[string]bool
	defaults map[string]string
}

func readProfiles(ctx context.Context, tx pgx.Tx, server string) (profiles, error) {
	result := profiles{holds: map[string]bool{}, defaults: map[string]string{}}
	rows, err := tx.Query(ctx, `SELECT p.profile_uuid,COALESCE(p.definition->'await_device_configured'='true'::jsonb,false),COALESCE(d.platform,'')
FROM mdm_ade_profiles p LEFT JOIN mdm_ade_profile_defaults d ON d.server_id=p.server_id AND d.profile_uuid=p.profile_uuid
WHERE p.server_id=$1`, server)
	if err != nil {
		return result, err
	}
	var id, platform string
	var holds bool
	_, err = pgx.ForEachRow(rows, []any{&id, &holds, &platform}, func() error {
		result.holds[id] = holds
		if platform != "" {
			result.defaults[platform] = id
		}
		return nil
	})
	return result, err
}

// profileItems checks each platform with devices still to move. The profile a
// device will get is the one assigned to it, or else its platform's default.
func profileItems(shot *snapshot, known profiles) []ReadinessItem {
	type need struct{ missing, loose bool }
	needs := map[string]*need{}
	for _, device := range shot.devices {
		platform := platformOf(device.facts.family())
		reason, _ := derive(device.facts, shot.source)
		if platform == "" || StateOf(reason) == StateMoved {
			continue
		}
		if needs[platform] == nil {
			needs[platform] = &need{}
		}
		profile := known.defaults[platform]
		if device.facts.ade != nil && device.facts.ade.profile != "" {
			profile = device.facts.ade.profile
		}
		needs[platform].missing = needs[platform].missing || profile == ""
		needs[platform].loose = needs[platform].loose || !known.holds[profile]
	}
	var items []ReadinessItem
	for _, platform := range []string{"macos", "ios", "ipados"} {
		found := needs[platform]
		if found == nil {
			continue
		}
		result := item(ItemEnrolmentProfile, StatusOK, "", nil)
		switch {
		case found.missing:
			result = item(ItemEnrolmentProfile, StatusBlocker, CauseProfileMissing, nil)
		case found.loose:
			result = item(ItemEnrolmentProfile, StatusWarning, CauseProfileDoesNotHold, nil)
		}
		result.Platform = &platform
		items = append(items, result)
	}
	return items
}

func available(shot *snapshot, obstacleTo func(facts, source) ScheduleObstacle) Schedulable {
	result := Schedulable{Obstacles: []ObstacleCount{}}
	counts := map[ScheduleObstacle]int{}
	for _, device := range shot.devices {
		if reason, _ := derive(device.facts, shot.source); StateOf(reason) == StateMoved {
			continue
		}
		if obstacle := obstacleTo(device.facts, shot.source); obstacle != "" {
			counts[obstacle]++
			result.Unavailable++
		} else {
			result.Available++
		}
	}
	for _, obstacle := range ScheduleObstacles() {
		if counts[obstacle] != 0 {
			result.Obstacles = append(result.Obstacles, ObstacleCount{Obstacle: obstacle, Count: counts[obstacle]})
		}
	}
	return result
}
