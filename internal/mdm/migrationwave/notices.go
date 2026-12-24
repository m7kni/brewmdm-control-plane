package migrationwave

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// member is one serial number of one wave.
type member struct {
	wave   uuid.UUID
	serial string
}

// RaiseNotices compares every open wave with what was last notified about it.
// It raises one event for the devices of a wave that have turned to failed, and
// one when a wave has no waiting device left. What it has notified is stored
// whether or not anyone subscribes, so a new subscription replays nothing. A
// device that recovers and fails again is notified again, and so is a wave that
// had devices waiting again. Any node may call it at any time.
func (s *Service) RaiseNotices(ctx context.Context) error {
	if !s.valid() || ctx == nil {
		return ErrInvalid
	}
	connected := s.apple.connected(ctx)
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return s.raiseNotices(ctx, tx, moment{now: now, connected: connected})
	})
	if raisedElsewhere(err) {
		return nil
	}
	return known(err)
}

// raisedElsewhere reports that another node recorded the same change first.
// This pass wrote nothing, and the next one starts from what that node stored.
func raisedElsewhere(err error) bool {
	var database *pgconn.PgError
	if !errors.As(err, &database) {
		return false
	}
	switch database.Code {
	case "40001": // serialization_failure
		return true
	case "23505": // unique_violation
		return database.ConstraintName == "mdm_migration_wave_failures_pkey" || database.ConstraintName == "mdm_migration_wave_notices_finished_idx"
	default:
		return false
	}
}

func (s *Service) raiseNotices(ctx context.Context, tx pgx.Tx, at moment) error {
	rows, err := tx.Query(ctx, `SELECT id FROM mdm_migration_waves WHERE closed_at IS NULL ORDER BY id`)
	if err != nil {
		return err
	}
	waves, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT wave_id,serial_number FROM mdm_migration_wave_failures`)
	if err != nil {
		return err
	}
	// What is left here after the walk below is no longer failed.
	notified := map[member]bool{}
	var stored member
	if _, err := pgx.ForEachRow(rows, []any{&stored.wave, &stored.serial}, func() error {
		notified[stored] = true
		return nil
	}); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `SELECT wave_id FROM mdm_migration_wave_notices WHERE kind='finished' AND cleared_at IS NULL`)
	if err != nil {
		return err
	}
	finished := map[uuid.UUID]bool{}
	var wave uuid.UUID
	if _, err := pgx.ForEachRow(rows, []any{&wave}, func() error {
		finished[wave] = true
		return nil
	}); err != nil {
		return err
	}

	counts, failed := map[uuid.UUID]*Counts{}, map[uuid.UUID][]string{}
	for _, id := range waves {
		counts[id] = &Counts{}
	}
	if len(waves) != 0 {
		shot, err := s.snapshot(ctx, tx, waves, at)
		if err != nil {
			return err
		}
		for _, device := range shot.devices {
			reason, _ := derive(device.facts, shot.source)
			state := StateOf(reason)
			counts[device.wave].add(state)
			if state != StateFailed {
				continue
			}
			key := member{wave: device.wave, serial: device.facts.serial}
			if notified[key] {
				delete(notified, key)
			} else {
				failed[device.wave] = append(failed[device.wave], device.facts.serial)
			}
		}
	}

	if len(notified) != 0 {
		var from []uuid.UUID
		var serials []string
		for key := range notified {
			from, serials = append(from, key.wave), append(serials, key.serial)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM mdm_migration_wave_failures f USING unnest($1::uuid[],$2::text[]) AS gone(wave_id,serial_number)
WHERE f.wave_id=gone.wave_id AND f.serial_number=gone.serial_number`, from, serials); err != nil {
			return err
		}
	}
	for _, id := range waves {
		count := *counts[id]
		if serials := failed[id]; len(serials) != 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_migration_wave_failures(wave_id,serial_number) SELECT $1::uuid,unnest($2::text[])`, id, serials); err != nil {
				return err
			}
			if err := raise(ctx, tx, notification.MigrationWaveDevicesFailed, "devices-failed", id, len(serials), count, at.now); err != nil {
				return err
			}
		}
		done := count.Waiting == 0 && count.Moved+count.Failed != 0
		switch {
		case done && !finished[id]:
			if err := raise(ctx, tx, notification.MigrationWaveFinished, "finished", id, 0, count, at.now); err != nil {
				return err
			}
		case !done && finished[id]:
			if _, err := tx.Exec(ctx, `UPDATE mdm_migration_wave_notices SET cleared_at=$2 WHERE wave_id=$1 AND kind='finished' AND cleared_at IS NULL`, id, at.now); err != nil {
				return err
			}
		}
	}
	return nil
}

// raise stores one notice and hands its event to the notification outbox.
func raise(ctx context.Context, tx pgx.Tx, event notification.EventType, kind string, wave uuid.UUID, newlyFailed int, count Counts, at time.Time) error {
	id := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_migration_wave_notices(id,wave_id,kind,newly_failed,waiting_devices,moved_devices,failed_devices,raised_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, id, wave, kind, newlyFailed, count.Waiting, count.Moved, count.Failed, at); err != nil {
		return err
	}
	return notification.RecordSubjectInTx(ctx, tx, event, id.String(), nil, nil)
}
