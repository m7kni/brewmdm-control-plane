package migrationwave

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// Counts are a wave's devices by state.
type Counts struct {
	Waiting int `json:"waiting"`
	Moved   int `json:"moved"`
	Failed  int `json:"failed"`
}

func (c *Counts) add(state State) {
	switch state {
	case StateWaiting:
		c.Waiting++
	case StateMoved:
		c.Moved++
	case StateFailed:
		c.Failed++
	}
}

// Summary is a wave as the list shows it.
type Summary struct {
	Wave
	DeviceCount int    `json:"deviceCount"`
	Counts      Counts `json:"counts"`
}

// Page is one page of waves, newest first.
type Page struct {
	Waves      []Summary `json:"waves"`
	NextCursor *string   `json:"nextCursor"`
}

// ReasonCount is how many devices of a wave share a reason.
type ReasonCount struct {
	State  State  `json:"state"`
	Reason Reason `json:"reason"`
	Count  int    `json:"count"`
}

// Detail is one wave with its devices counted and its readiness checked.
type Detail struct {
	Summary
	Reasons   []ReasonCount `json:"reasons"`
	Readiness Readiness     `json:"readiness"`
}

// Refusal is where and why an Automated Device Enrolment was refused.
type Refusal struct {
	Stage string `json:"stage"`
	Cause string `json:"cause"`
}

// Device is one device of a wave with its derived status. AppleObservedAt is
// when Apple last answered for this device, because Apple's state can lag.
type Device struct {
	SerialNumber    string     `json:"serialNumber"`
	Note            *string    `json:"note"`
	AddedAt         time.Time  `json:"addedAt"`
	ProductFamily   *string    `json:"productFamily"`
	State           State      `json:"state"`
	Reason          Reason     `json:"reason"`
	Flags           []Flag     `json:"flags"`
	Setup           *Setup     `json:"setup"`
	EnrolmentID     *string    `json:"enrolmentId"`
	MovedAt         *time.Time `json:"movedAt"`
	Deadline        *time.Time `json:"deadline"`
	Refusal         *Refusal   `json:"refusal"`
	AppleCause      *string    `json:"appleCause"`
	AppleObservedAt *time.Time `json:"appleObservedAt"`
}

// DevicePage is one page of a wave's devices in serial number order.
type DevicePage struct {
	Devices    []Device `json:"devices"`
	NextCursor *string  `json:"nextCursor"`
}

// DeviceFilter narrows a device read. Zero values mean everything. After is
// the last serial number of the page before.
type DeviceFilter struct {
	State  State
	Reason Reason
	After  string
}

// List returns open waves, or closed ones, with their devices counted. After
// is the last wave of the page before, or "".
func (s *Service) List(ctx context.Context, session auth.Session, closed bool, after string) (Page, error) {
	var cursor *uuid.UUID
	if after != "" {
		id, err := parseID(after)
		if err != nil {
			return Page{}, ErrInvalid
		}
		cursor = &id
	}
	page := Page{Waves: []Summary{}}
	err := s.withRead(ctx, session, func(tx pgx.Tx, at moment) error {
		rows, err := tx.Query(ctx, `SELECT id,name,note,planned_deadline,revision,created_at,updated_at,closed_at
FROM mdm_migration_waves
WHERE (closed_at IS NOT NULL)=$1
  AND ($2::uuid IS NULL OR (created_at,id)<(SELECT last.created_at,last.id FROM mdm_migration_waves last WHERE last.id=$2))
ORDER BY created_at DESC,id DESC LIMIT $3`, closed, cursor, s.limits.OpenWaves+1)
		if err != nil {
			return err
		}
		waves, err := pgx.CollectRows(rows, scanWave)
		if err != nil {
			return err
		}
		if len(waves) > s.limits.OpenWaves {
			waves = waves[:s.limits.OpenWaves]
			page.NextCursor = &waves[len(waves)-1].ID
		}
		index := make(map[uuid.UUID]int, len(waves))
		ids := make([]uuid.UUID, len(waves))
		for position, wave := range waves {
			ids[position] = uuid.MustParse(wave.ID)
			index[ids[position]] = position
			page.Waves = append(page.Waves, Summary{Wave: wave})
		}
		shot, err := s.snapshot(ctx, tx, ids, at)
		if err != nil {
			return err
		}
		for _, device := range shot.devices {
			summary := &page.Waves[index[device.wave]]
			reason, _ := derive(device.facts, shot.source)
			summary.DeviceCount++
			summary.Counts.add(StateOf(reason))
		}
		return nil
	})
	if err != nil {
		return Page{}, err
	}
	return page, nil
}

// Read returns one wave, open or closed, with its devices counted by state
// and reason and its readiness.
func (s *Service) Read(ctx context.Context, session auth.Session, wave string) (Detail, error) {
	id, err := parseID(wave)
	if err != nil {
		return Detail{}, err
	}
	var detail Detail
	err = s.withRead(ctx, session, func(tx pgx.Tx, at moment) error {
		found, err := readWave(ctx, tx, id)
		if err != nil {
			return err
		}
		detail = Detail{Summary: Summary{Wave: found}, Reasons: []ReasonCount{}}
		shot, err := s.snapshot(ctx, tx, []uuid.UUID{id}, at)
		if err != nil {
			return err
		}
		counts := map[Reason]int{}
		for _, device := range shot.devices {
			reason, _ := derive(device.facts, shot.source)
			counts[reason]++
			detail.DeviceCount++
			detail.Counts.add(StateOf(reason))
		}
		for _, entry := range reasonStates {
			if count := counts[entry.reason]; count != 0 {
				detail.Reasons = append(detail.Reasons, ReasonCount{State: entry.state, Reason: entry.reason, Count: count})
			}
		}
		detail.Readiness, err = s.readiness(ctx, tx, shot)
		return err
	})
	if err != nil {
		return Detail{}, err
	}
	return detail, nil
}

// Devices returns one page of a wave's devices with their status, all derived
// from one snapshot. A wave is bounded, so filtering reads all of it.
func (s *Service) Devices(ctx context.Context, session auth.Session, wave string, filter DeviceFilter) (DevicePage, error) {
	id, err := parseID(wave)
	if err != nil {
		return DevicePage{}, err
	}
	if filter.State != "" && !slices.Contains(States(), filter.State) || filter.Reason != "" && StateOf(filter.Reason) == "" {
		return DevicePage{}, ErrInvalid
	}
	if filter.After != "" {
		if serial, cause := cleanSerial(filter.After, s.limits.SerialNumberBytes); cause != "" || serial != filter.After {
			return DevicePage{}, ErrInvalid
		}
	}
	page := DevicePage{Devices: []Device{}}
	err = s.withRead(ctx, session, func(tx pgx.Tx, at moment) error {
		if _, err := readWave(ctx, tx, id); err != nil {
			return err
		}
		shot, err := s.snapshot(ctx, tx, []uuid.UUID{id}, at)
		if err != nil {
			return err
		}
		for _, entry := range shot.devices {
			if entry.facts.serial <= filter.After {
				continue
			}
			device := describe(entry.facts, shot.source)
			if filter.State != "" && device.State != filter.State || filter.Reason != "" && device.Reason != filter.Reason {
				continue
			}
			if len(page.Devices) == s.limits.PageItems {
				page.NextCursor = &page.Devices[len(page.Devices)-1].SerialNumber
				break
			}
			page.Devices = append(page.Devices, device)
		}
		return nil
	})
	if err != nil {
		return DevicePage{}, err
	}
	return page, nil
}

// AppleDevice is a device of the synced Apple Business list that could join a
// wave. AssignedHere means Apple already assigns it to this service.
type AppleDevice struct {
	SerialNumber  string  `json:"serialNumber"`
	ProductFamily *string `json:"productFamily"`
	AssignedHere  bool    `json:"assignedHere"`
}

// AppleDevicePage is one page of the synced list in serial number order.
// ObservedAt is its last complete read, nil when there has been none.
type AppleDevicePage struct {
	ObservedAt *time.Time    `json:"observedAt"`
	Devices    []AppleDevice `json:"devices"`
	NextCursor *string       `json:"nextCursor"`
}

// AppleDevices returns the devices of the latest complete Apple Business list
// that are neither enrolled here nor in an open wave. Search is any part of a
// serial number; after is the last serial number of the page before.
func (s *Service) AppleDevices(ctx context.Context, session auth.Session, search, after string) (AppleDevicePage, error) {
	if search != "" {
		part, cause := cleanSerial(search, s.limits.SerialNumberBytes)
		if cause != "" {
			return AppleDevicePage{}, ErrInvalid
		}
		search = part
	}
	if after != "" {
		if _, cause := cleanSerial(after, s.limits.SerialNumberBytes); cause != "" {
			return AppleDevicePage{}, ErrInvalid
		}
	}
	page := AppleDevicePage{Devices: []AppleDevice{}}
	err := s.withRead(ctx, session, func(tx pgx.Tx, _ moment) error {
		err := tx.QueryRow(ctx, `SELECT listing_completed_at FROM apple_business_sync_state WHERE singleton`).Scan(&page.ObservedAt)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if page.ObservedAt == nil {
			return nil
		}
		rows, err := tx.Query(ctx, `SELECT d.serial_number,max(d.product_family),
  COALESCE(bool_or(s.linkage_server_id=$3 AND d.linked_server_id=$3 AND d.linked_generation>=s.linkage_complete_generation),false)
FROM apple_business_org_devices d JOIN apple_business_sync_state s ON s.singleton
WHERE s.listing_complete_generation IS NOT NULL AND d.listed_generation>=s.listing_complete_generation
  AND d.serial_number ~ '^[!-~]+$' AND d.serial_number>$1 AND strpos(d.serial_number,$2)>0
  AND NOT EXISTS(SELECT 1 FROM mdm_migration_wave_devices w WHERE w.serial_number=d.serial_number AND w.in_open_wave)
  AND NOT EXISTS(SELECT 1 FROM mdm_devices m
    JOIN mdm_enrolments e ON e.device_channel_id=m.device_channel_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
    WHERE m.serial_number=d.serial_number)
GROUP BY d.serial_number ORDER BY d.serial_number LIMIT $4`, after, search, s.apple.ServerID, s.limits.PageItems+1)
		if err != nil {
			return err
		}
		devices, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (AppleDevice, error) {
			var device AppleDevice
			err := row.Scan(&device.SerialNumber, &device.ProductFamily, &device.AssignedHere)
			return device, err
		})
		if err != nil {
			return err
		}
		if len(devices) > s.limits.PageItems {
			devices = devices[:s.limits.PageItems]
			page.NextCursor = &devices[len(devices)-1].SerialNumber
		}
		page.Devices = append(page.Devices, devices...)
		return nil
	})
	if err != nil {
		return AppleDevicePage{}, err
	}
	return page, nil
}

// describe turns a device's facts into its row, with the evidence its reason
// rests on.
func describe(f facts, from source) Device {
	reason, flags := derive(f, from)
	device := Device{SerialNumber: f.serial, Note: f.note, AddedAt: f.addedAt, State: StateOf(reason), Reason: reason, Flags: append([]Flag{}, flags...)}
	if family := f.family(); family != "" {
		device.ProductFamily = &family
	}
	if apple := f.apple(); apple != nil {
		device.Deadline, device.AppleObservedAt = apple.deadline, apple.observedAt
	}
	switch reason {
	case ReasonManagedMigration, ReasonAutomatedEnrolment, ReasonEnrolledByHand:
		enrolment := f.enrolments[0]
		id := enrolment.id.String()
		device.EnrolmentID, device.MovedAt = &id, &enrolment.movedAt
		if enrolment.setup != "" {
			device.Setup = &enrolment.setup
		}
	case ReasonEnrolmentRefused:
		device.Refusal = &Refusal{Stage: f.refusal.stage, Cause: f.refusal.cause}
	case ReasonAppleRefusedRequest, ReasonAppleRequestUnconfirmed:
		if f.activity.cause != "" {
			device.AppleCause = &f.activity.cause
		}
	}
	return device
}

func readWave(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Wave, error) {
	rows, err := tx.Query(ctx, `SELECT id,name,note,planned_deadline,revision,created_at,updated_at,closed_at FROM mdm_migration_waves WHERE id=$1`, id)
	if err != nil {
		return Wave{}, err
	}
	wave, err := pgx.CollectExactlyOneRow(rows, scanWave)
	if errors.Is(err, pgx.ErrNoRows) {
		return Wave{}, ErrNotFound
	}
	return wave, err
}

// waveDevice is one row of one wave.
type waveDevice struct {
	wave  uuid.UUID
	facts facts
}

// snapshot is everything the status and readiness rules read, taken in one
// transaction.
type snapshot struct {
	source          source
	listingAt       *time.Time   // the last complete read of the organisation's devices
	adeServer       string       // "" without an Automated Device Enrolment token
	adeTokenExpires *time.Time   // nil when the token has no recorded expiry
	devices         []waveDevice // in serial number order
}

// snapshot reads the facts behind every device of the waves. Each source is
// read once for all of them and matched by serial number here.
func (s *Service) snapshot(ctx context.Context, tx pgx.Tx, waves []uuid.UUID, at moment) (*snapshot, error) {
	shot := &snapshot{source: source{now: at.now, connected: at.connected, overdueGrace: time.Duration(s.limits.OverdueGraceHours) * time.Hour}}
	err := tx.QueryRow(ctx, `SELECT listing_completed_at,linkage_complete_generation IS NOT NULL AND linkage_server_id=$1
FROM apple_business_sync_state WHERE singleton`, s.apple.ServerID).Scan(&shot.listingAt, &shot.source.linkageComplete)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	shot.source.listingComplete = shot.listingAt != nil
	err = tx.QueryRow(ctx, `SELECT COALESCE(server_uuid,''),expires_at FROM mdm_instance_credentials
WHERE credential_kind='ade-token' AND secret_reference='postgres:mdm-ade-token'`).Scan(&shot.adeServer, &shot.adeTokenExpires)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT wave_id,serial_number,note,added_at FROM mdm_migration_wave_devices WHERE wave_id=ANY($1::uuid[])`, waves)
	if err != nil {
		return nil, err
	}
	if shot.devices, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (waveDevice, error) {
		var device waveDevice
		err := row.Scan(&device.wave, &device.facts.serial, &device.facts.note, &device.facts.addedAt)
		return device, err
	}); err != nil {
		return nil, err
	}
	if len(shot.devices) == 0 {
		return shot, nil
	}
	slices.SortFunc(shot.devices, func(a, b waveDevice) int { return cmp.Compare(a.facts.serial, b.facts.serial) })
	bySerial := make(map[string][]*facts, len(shot.devices))
	for index := range shot.devices {
		device := &shot.devices[index].facts
		bySerial[device.serial] = append(bySerial[device.serial], device)
	}
	for _, load := range []func(context.Context, pgx.Tx, *snapshot, []uuid.UUID, map[string][]*facts) error{
		loadEnrolments, s.loadAppleBusiness, loadAutomatedEnrolment, loadAgents,
	} {
		if err := load(ctx, tx, shot, waves, bySerial); err != nil {
			return nil, err
		}
	}
	return shot, nil
}

// loadEnrolments reads current device enrolments, and for each whether it
// came through Automated Device Enrolment and by managed migration. A device
// that was enrolled here before keeps its row, so created_at can be years older
// than a managed migration.
func loadEnrolments(ctx context.Context, tx pgx.Tx, _ *snapshot, waves []uuid.UUID, bySerial map[string][]*facts) error {
	rows, err := tx.Query(ctx, `SELECT d.serial_number,e.id,COALESCE(m.activated_at,e.created_at),
  EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges b WHERE b.actual_enrolment_id=e.id AND b.state='active' AND b.serial_number=d.serial_number),
  CASE WHEN m.enrolment_id IS NULL THEN '' ELSE COALESCE(m.release_outcome,'held') END
FROM mdm_devices d
JOIN mdm_enrolments e ON e.device_channel_id=d.device_channel_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
LEFT JOIN mdm_ade_managed_migrations m ON m.enrolment_id=e.id AND m.authentication_generation=d.authentication_generation
WHERE d.serial_number IN (SELECT w.serial_number FROM mdm_migration_wave_devices w WHERE w.wave_id=ANY($1::uuid[]))`, waves)
	if err != nil {
		return err
	}
	var serial string
	var enrolment enrolmentFacts
	_, err = pgx.ForEachRow(rows, []any{&serial, &enrolment.id, &enrolment.movedAt, &enrolment.bridge, &enrolment.setup}, func() error {
		for _, device := range bySerial[serial] {
			device.enrolments = append(device.enrolments, enrolment)
		}
		return nil
	})
	return err
}

// loadAppleBusiness reads Apple's record of each device from the latest
// complete listing, and the latest request a wave made to Apple about it.
func (s *Service) loadAppleBusiness(ctx context.Context, tx pgx.Tx, _ *snapshot, waves []uuid.UUID, bySerial map[string][]*facts) error {
	rows, err := tx.Query(ctx, `SELECT d.serial_number,d.org_device_id,COALESCE(d.product_family,''),
  COALESCE(s.linkage_server_id=$2 AND d.linked_server_id=$2 AND d.linked_generation>=s.linkage_complete_generation,false),
  COALESCE(d.migration_capable,false),d.migration_capable IS NULL,COALESCE(d.migration_status,''),d.migration_deadline,d.detail_observed_at
FROM apple_business_org_devices d JOIN apple_business_sync_state s ON s.singleton
WHERE s.listing_complete_generation IS NOT NULL AND d.listed_generation>=s.listing_complete_generation
  AND d.serial_number IN (SELECT w.serial_number FROM mdm_migration_wave_devices w WHERE w.wave_id=ANY($1::uuid[]))`, waves, s.apple.ServerID)
	if err != nil {
		return err
	}
	var serial string
	var org orgFacts
	if _, err := pgx.ForEachRow(rows, []any{&serial, &org.id, &org.family, &org.linkedHere, &org.capable, &org.capabilityUnknown, &org.status, &org.deadline, &org.observedAt}, func() error {
		for _, device := range bySerial[serial] {
			device.org = append(device.org, org)
		}
		return nil
	}); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT ON (d.serial_number) d.serial_number,x.org_device_id,a.outcome,COALESCE(a.cause,''),COALESCE(a.resolved_at,a.requested_at)
FROM mdm_migration_wave_activities wa
JOIN apple_business_activities a ON a.id=wa.activity_id
JOIN apple_business_activity_devices x ON x.activity_id=a.id
JOIN apple_business_org_devices d ON d.org_device_id=x.org_device_id
WHERE d.serial_number IN (SELECT w.serial_number FROM mdm_migration_wave_devices w WHERE w.wave_id=ANY($1::uuid[]))
ORDER BY d.serial_number,a.requested_at DESC,a.id DESC`, waves)
	if err != nil {
		return err
	}
	var orgDevice string
	var activity activityFacts
	_, err = pgx.ForEachRow(rows, []any{&serial, &orgDevice, &activity.outcome, &activity.cause, &activity.at}, func() error {
		latest := activity
		for _, device := range bySerial[serial] {
			// A missing listing is no confirmation. Never attribute the original request to a replacement Apple record.
			apple := device.apple()
			if (apple != nil && apple.id == orgDevice) || (len(device.org) == 0 && activity.outcome == "pending") {
				device.activity = &latest
			}
		}
		return nil
	})
	return err
}

// loadAutomatedEnrolment reads this service's own Automated Device Enrolment
// record of each device, its latest profile assignment and latest refusal.
func loadAutomatedEnrolment(ctx context.Context, tx pgx.Tx, shot *snapshot, waves []uuid.UUID, bySerial map[string][]*facts) error {
	if shot.adeServer == "" {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT d.serial_number,COALESCE(d.document->>'device_family',''),
  CASE WHEN d.document->>'profile_status' IN ('assigned','pushed') THEN COALESCE(d.document->>'profile_uuid','') ELSE '' END,
  COALESCE((SELECT a.state FROM mdm_ade_profile_assignments a WHERE a.server_id=d.server_id AND a.serial_number=d.serial_number ORDER BY a.observed_at DESC,a.profile_uuid LIMIT 1),'')
FROM mdm_ade_devices d
WHERE d.server_id=$2 AND NOT d.deleted
  AND d.serial_number IN (SELECT w.serial_number FROM mdm_migration_wave_devices w WHERE w.wave_id=ANY($1::uuid[]))`, waves, shot.adeServer)
	if err != nil {
		return err
	}
	var serial string
	var ade adeFacts
	if _, err := pgx.ForEachRow(rows, []any{&serial, &ade.family, &ade.profile, &ade.assignment}, func() error {
		record := ade
		for _, device := range bySerial[serial] {
			device.ade = &record
		}
		return nil
	}); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT ON (r.serial_number) r.serial_number,r.stage,r.cause,r.refused_at
FROM mdm_ade_device_refusals r
WHERE r.server_id=$2 AND r.serial_number IN (SELECT w.serial_number FROM mdm_migration_wave_devices w WHERE w.wave_id=ANY($1::uuid[]))
ORDER BY r.serial_number,r.refused_at DESC`, waves, shot.adeServer)
	if err != nil {
		return err
	}
	var refusal refusalFacts
	_, err = pgx.ForEachRow(rows, []any{&serial, &refusal.stage, &refusal.cause, &refusal.at}, func() error {
		latest := refusal
		for _, device := range bySerial[serial] {
			device.refusal = &latest
		}
		return nil
	})
	return err
}

// loadAgents reads which serial numbers an active BrewMDM agent reports.
func loadAgents(ctx context.Context, tx pgx.Tx, _ *snapshot, waves []uuid.UUID, bySerial map[string][]*facts) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT observation.facts #>> '{hardware,serialNumber}'
FROM managed_endpoints endpoint
JOIN device_fact_heads head ON head.device_id=endpoint.id
JOIN device_fact_observations observation ON observation.id=head.observation_id
WHERE endpoint.status='active'
  AND observation.facts #>> '{hardware,serialNumber}' IN (SELECT w.serial_number FROM mdm_migration_wave_devices w WHERE w.wave_id=ANY($1::uuid[]))`, waves)
	if err != nil {
		return err
	}
	var serial string
	_, err = pgx.ForEachRow(rows, []any{&serial}, func() error {
		for _, device := range bySerial[serial] {
			device.agent = true
		}
		return nil
	})
	return err
}
