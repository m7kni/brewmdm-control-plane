package migrationwave

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// openWavesLock makes creates take turns, so that the count of open waves holds
// until the new wave commits. It is a statement of its own: the count after it
// then sees every wave committed while it waited.
const openWavesLock = `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.mdm-migration-waves.open/v1',0))`

// addAttempts bounds how often an add looks again for a serial number that
// left another wave between the insert and the lookup.
const addAttempts = 3

// AddedDevice is a device the request put in the wave.
type AddedDevice struct {
	Line         int    `json:"line"`
	SerialNumber string `json:"serialNumber"`
}

// OtherWaveDevice is a device another open wave already holds.
type OtherWaveDevice struct {
	Line         int    `json:"line"`
	SerialNumber string `json:"serialNumber"`
	WaveID       string `json:"waveId"`
	WaveName     string `json:"waveName"`
}

// AddResult says what became of every entry of a request to add devices.
// Applied is false when an invalid entry stopped the whole request, and then
// only Invalid is filled.
type AddResult struct {
	Applied       bool              `json:"applied"`
	Revision      int64             `json:"revision"`
	Added         []AddedDevice     `json:"added"`
	AlreadyInWave []AddedDevice     `json:"alreadyInWave"`
	InOtherWave   []OtherWaveDevice `json:"inOtherWave"`
	Invalid       []InvalidEntry    `json:"invalid"`
}

// RemoveResult says which named devices left the wave and which it did not hold.
type RemoveResult struct {
	Revision  int64    `json:"revision"`
	Removed   []string `json:"removed"`
	NotInWave []string `json:"notInWave"`
}

// Create opens a wave. Its name is unique among all waves, closed ones too.
func (s *Service) Create(ctx context.Context, session auth.Session, details Details) (Wave, error) {
	if !s.valid() {
		return Wave{}, ErrInvalid
	}
	details, err := details.normalise(s.limits)
	if err != nil {
		return Wave{}, err
	}
	var wave Wave
	err = s.withWrite(ctx, session, func(tx pgx.Tx, by actor) error {
		if _, err := tx.Exec(ctx, openWavesLock); err != nil {
			return err
		}
		var open int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mdm_migration_waves WHERE closed_at IS NULL`).Scan(&open); err != nil {
			return err
		}
		if open >= s.limits.OpenWaves {
			return ErrTooManyWaves
		}
		id := uuid.New()
		rows, err := tx.Query(ctx, `INSERT INTO mdm_migration_waves(id,name,note,planned_deadline,created_by_user_id,created_at,updated_at)
VALUES($1,$2,$3,$4,$5,$6,$6)
RETURNING id,name,note,planned_deadline,revision,created_at,updated_at,closed_at`, id, details.Name, details.Note, details.PlannedDeadline, by.user, by.now)
		if err != nil {
			return err
		}
		if wave, err = pgx.CollectExactlyOneRow(rows, scanWave); err != nil {
			return nameConflict(err)
		}
		return s.record(ctx, tx, by, id, audit.MDMMigrationWave{Event: audit.MDMMigrationWaveCreated, Revision: wave.Revision, Name: wave.Name})
	})
	if err != nil {
		return Wave{}, err
	}
	return wave, nil
}

// Update replaces an open wave's details, given the revision they were read at.
func (s *Service) Update(ctx context.Context, session auth.Session, wave string, expectedRevision int64, details Details) (Wave, error) {
	if !s.valid() {
		return Wave{}, ErrInvalid
	}
	id, err := parseID(wave)
	if err != nil {
		return Wave{}, err
	}
	if details, err = details.normalise(s.limits); err != nil {
		return Wave{}, err
	}
	var result Wave
	err = s.withWrite(ctx, session, func(tx pgx.Tx, by actor) error {
		current, err := lockOpenWave(ctx, tx, id)
		if err != nil {
			return err
		}
		if current.Revision != expectedRevision {
			return ErrChanged
		}
		rows, err := tx.Query(ctx, `UPDATE mdm_migration_waves SET name=$2,note=$3,planned_deadline=$4,revision=revision+1,updated_at=greatest(updated_at,$5)
WHERE id=$1
RETURNING id,name,note,planned_deadline,revision,created_at,updated_at,closed_at`, id, details.Name, details.Note, details.PlannedDeadline, by.now)
		if err != nil {
			return err
		}
		if result, err = pgx.CollectExactlyOneRow(rows, scanWave); err != nil {
			return nameConflict(err)
		}
		return s.record(ctx, tx, by, id, audit.MDMMigrationWave{Event: audit.MDMMigrationWaveUpdated, Revision: result.Revision, Name: result.Name})
	})
	if err != nil {
		return Wave{}, err
	}
	return result, nil
}

// Close closes a wave for good. Its rows are kept and stay readable, and its
// serial numbers may join another open wave.
func (s *Service) Close(ctx context.Context, session auth.Session, wave string) (Wave, error) {
	id, err := parseID(wave)
	if err != nil {
		return Wave{}, err
	}
	var result Wave
	err = s.withWrite(ctx, session, func(tx pgx.Tx, by actor) error {
		if _, err := lockOpenWave(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_migration_wave_devices SET in_open_wave=false WHERE wave_id=$1`, id); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `UPDATE mdm_migration_waves SET closed_at=greatest(updated_at,$3),closed_by_user_id=$2,revision=revision+1,updated_at=greatest(updated_at,$3)
WHERE id=$1
RETURNING id,name,note,planned_deadline,revision,created_at,updated_at,closed_at`, id, by.user, by.now)
		if err != nil {
			return err
		}
		if result, err = pgx.CollectExactlyOneRow(rows, scanWave); err != nil {
			return err
		}
		return s.record(ctx, tx, by, id, audit.MDMMigrationWave{Event: audit.MDMMigrationWaveClosed, Revision: result.Revision})
	})
	if err != nil {
		return Wave{}, err
	}
	return result, nil
}

// AddDevices puts devices in an open wave and says what became of each entry.
// One invalid entry stops the whole request unless skipInvalid is set. A
// device in another open wave stays there, and a device already in this wave
// keeps the note it has.
func (s *Service) AddDevices(ctx context.Context, session auth.Session, wave string, entries []Entry, skipInvalid bool) (AddResult, error) {
	if !s.valid() || len(entries) == 0 {
		return AddResult{}, ErrInvalid
	}
	id, err := parseID(wave)
	if err != nil {
		return AddResult{}, err
	}
	valid, invalid := checkEntries(entries, s.limits)
	var result AddResult
	err = s.writeWave(ctx, session, id, func(tx pgx.Tx, by actor) error {
		current, err := lockOpenWave(ctx, tx, id)
		if err != nil {
			return err
		}
		result = AddResult{Revision: current.Revision, Added: []AddedDevice{}, AlreadyInWave: []AddedDevice{}, InOtherWave: []OtherWaveDevice{}, Invalid: append([]InvalidEntry{}, invalid...)}
		if len(invalid) != 0 && !skipInvalid {
			return nil
		}
		result.Applied = true
		if err := addDevices(ctx, tx, id, valid, by, &result); err != nil {
			return err
		}
		if len(result.Added) == 0 {
			return nil
		}
		var held int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM mdm_migration_wave_devices WHERE wave_id=$1`, id).Scan(&held); err != nil {
			return err
		}
		if held > s.limits.DevicesPerWave {
			return ErrTooManyDevices
		}
		if result.Revision, err = touch(ctx, tx, id, by.now); err != nil {
			return err
		}
		return s.record(ctx, tx, by, id, audit.MDMMigrationWave{Event: audit.MDMMigrationWaveDevicesAdded, Revision: result.Revision, DeviceCount: len(result.Added)})
	})
	if err != nil {
		return AddResult{}, err
	}
	return result, nil
}

// addDevices inserts the entries the wave can take and reports every one. The
// partial unique index decides which wave holds a serial number, so two waves
// adding it at once cannot both succeed.
func addDevices(ctx context.Context, tx pgx.Tx, wave uuid.UUID, entries []Entry, by actor, result *AddResult) error {
	pending := make([]Entry, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	var repeated []Entry
	for _, entry := range entries {
		if seen[entry.SerialNumber] {
			repeated = append(repeated, entry)
			continue
		}
		seen[entry.SerialNumber] = true
		pending = append(pending, entry)
	}
	elsewhere := map[string]holder{}
	for attempt := 0; len(pending) != 0; attempt++ {
		if attempt == addAttempts {
			return ErrUnavailable
		}
		added, err := insertDevices(ctx, tx, wave, pending, by)
		if err != nil {
			return err
		}
		holders := map[string]holder{}
		if len(added) != len(pending) {
			if holders, err = openHolders(ctx, tx, pending); err != nil {
				return err
			}
		}
		var again []Entry
		for _, entry := range pending {
			held, found := holders[entry.SerialNumber]
			switch {
			case added[entry.SerialNumber]:
				result.Added = append(result.Added, AddedDevice{Line: entry.Line, SerialNumber: entry.SerialNumber})
			case !found:
				again = append(again, entry)
			case held.wave == wave:
				result.AlreadyInWave = append(result.AlreadyInWave, AddedDevice{Line: entry.Line, SerialNumber: entry.SerialNumber})
			default:
				elsewhere[entry.SerialNumber] = held
				result.InOtherWave = append(result.InOtherWave, held.device(entry))
			}
		}
		pending = again
	}
	// A serial number given twice shares the fate of its first entry.
	for _, entry := range repeated {
		if held, found := elsewhere[entry.SerialNumber]; found {
			result.InOtherWave = append(result.InOtherWave, held.device(entry))
		} else {
			result.AlreadyInWave = append(result.AlreadyInWave, AddedDevice{Line: entry.Line, SerialNumber: entry.SerialNumber})
		}
	}
	byLine := func(a, b AddedDevice) int { return a.Line - b.Line }
	slices.SortFunc(result.Added, byLine)
	slices.SortFunc(result.AlreadyInWave, byLine)
	slices.SortFunc(result.InOtherWave, func(a, b OtherWaveDevice) int { return a.Line - b.Line })
	return nil
}

// holder is the open wave a serial number is in.
type holder struct {
	wave uuid.UUID
	name string
}

func (h holder) device(entry Entry) OtherWaveDevice {
	return OtherWaveDevice{Line: entry.Line, SerialNumber: entry.SerialNumber, WaveID: h.wave.String(), WaveName: h.name}
}

func insertDevices(ctx context.Context, tx pgx.Tx, wave uuid.UUID, entries []Entry, by actor) (map[string]bool, error) {
	serials, notes := make([]string, len(entries)), make([]string, len(entries))
	for index, entry := range entries {
		serials[index], notes[index] = entry.SerialNumber, entry.Note
	}
	// The order keeps two waves adding the same serial numbers from
	// deadlocking on each other.
	rows, err := tx.Query(ctx, `INSERT INTO mdm_migration_wave_devices(wave_id,serial_number,note,added_by_user_id,added_at)
SELECT $1,entry.serial_number,nullif(entry.note,''),$4,$5
FROM unnest($2::text[],$3::text[]) AS entry(serial_number,note)
ORDER BY entry.serial_number COLLATE "C"
ON CONFLICT DO NOTHING
RETURNING serial_number`, wave, serials, notes, by.user, by.now)
	if err != nil {
		return nil, err
	}
	inserted, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	added := make(map[string]bool, len(inserted))
	for _, serial := range inserted {
		added[serial] = true
	}
	return added, nil
}

func openHolders(ctx context.Context, tx pgx.Tx, entries []Entry) (map[string]holder, error) {
	serials := make([]string, len(entries))
	for index, entry := range entries {
		serials[index] = entry.SerialNumber
	}
	rows, err := tx.Query(ctx, `SELECT d.serial_number,w.id,w.name
FROM mdm_migration_wave_devices d JOIN mdm_migration_waves w ON w.id=d.wave_id
WHERE d.in_open_wave AND d.serial_number=ANY($1::text[])`, serials)
	if err != nil {
		return nil, err
	}
	holders := map[string]holder{}
	var serial string
	var held holder
	_, err = pgx.ForEachRow(rows, []any{&serial, &held.wave, &held.name}, func() error {
		holders[serial] = held
		return nil
	})
	return holders, err
}

// RemoveDevices takes devices off a wave. A closed wave allows it too: a row
// and its note may name a person, so an administrator can always remove one.
func (s *Service) RemoveDevices(ctx context.Context, session auth.Session, wave string, serialNumbers []string) (RemoveResult, error) {
	if !s.valid() || len(serialNumbers) == 0 || len(serialNumbers) > s.limits.DevicesPerWave {
		return RemoveResult{}, ErrInvalid
	}
	id, err := parseID(wave)
	if err != nil {
		return RemoveResult{}, err
	}
	serials := make([]string, 0, len(serialNumbers))
	for _, value := range serialNumbers {
		serial, cause := cleanSerial(value, s.limits.SerialNumberBytes)
		if cause != "" {
			return RemoveResult{}, ErrInvalid
		}
		serials = append(serials, serial)
	}
	slices.Sort(serials)
	serials = slices.Compact(serials)
	var result RemoveResult
	err = s.writeWave(ctx, session, id, func(tx pgx.Tx, by actor) error {
		current, err := lockWave(ctx, tx, id)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `DELETE FROM mdm_migration_wave_devices WHERE wave_id=$1 AND serial_number=ANY($2::text[]) RETURNING serial_number`, id, serials)
		if err != nil {
			return err
		}
		removed, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		slices.Sort(removed)
		result = RemoveResult{Revision: current.Revision, Removed: append([]string{}, removed...), NotInWave: []string{}}
		for _, serial := range serials {
			if _, found := slices.BinarySearch(removed, serial); !found {
				result.NotInWave = append(result.NotInWave, serial)
			}
		}
		if len(removed) == 0 {
			return nil
		}
		if result.Revision, err = touch(ctx, tx, id, by.now); err != nil {
			return err
		}
		return s.record(ctx, tx, by, id, audit.MDMMigrationWave{Event: audit.MDMMigrationWaveDevicesRemoved, Revision: result.Revision, SerialNumbers: removed})
	})
	if err != nil {
		return RemoveResult{}, err
	}
	return result, nil
}

func scanWave(row pgx.CollectableRow) (Wave, error) {
	var wave Wave
	var id uuid.UUID
	err := row.Scan(&id, &wave.Name, &wave.Note, &wave.PlannedDeadline, &wave.Revision, &wave.CreatedAt, &wave.UpdatedAt, &wave.ClosedAt)
	wave.ID = id.String()
	return wave, err
}

// lockWave holds a wave through commit, so its rows and revision move together.
func lockWave(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Wave, error) {
	rows, err := tx.Query(ctx, `SELECT id,name,note,planned_deadline,revision,created_at,updated_at,closed_at FROM mdm_migration_waves WHERE id=$1 FOR UPDATE`, id)
	if err != nil {
		return Wave{}, err
	}
	wave, err := pgx.CollectExactlyOneRow(rows, scanWave)
	if errors.Is(err, pgx.ErrNoRows) {
		return Wave{}, ErrNotFound
	}
	return wave, err
}

func lockOpenWave(ctx context.Context, tx pgx.Tx, id uuid.UUID) (Wave, error) {
	wave, err := lockWave(ctx, tx, id)
	if err == nil && wave.ClosedAt != nil {
		return Wave{}, ErrClosed
	}
	return wave, err
}

// touch records that a locked wave's devices changed.
func touch(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) (int64, error) {
	var revision int64
	err := tx.QueryRow(ctx, `UPDATE mdm_migration_waves SET revision=revision+1,updated_at=greatest(updated_at,$2) WHERE id=$1 RETURNING revision`, id, now).Scan(&revision)
	return revision, err
}

func nameConflict(err error) error {
	var conflict *pgconn.PgError
	if errors.As(err, &conflict) && conflict.Code == "23505" && conflict.ConstraintName == "mdm_migration_waves_name_idx" {
		return ErrNameTaken
	}
	return err
}
