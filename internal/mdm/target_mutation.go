package mdm

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrTargetMutationSetChanged = errors.New("MDM target mutation set changed")

type TargetMutationPlan struct {
	EnrolmentIDs          []uuid.UUID
	DeviceChannelIDs      []string
	CertificateSHA256     [][]byte
	RequireIssuedIdentity bool
	// WritesPlatform marks a single-channel device report which can change
	// enrolment eligibility. Fence it before the channel and lineage prefix.
	WritesPlatform bool
}

// TargetMutationScope attests a completed transaction-entry prefix. Coverage is
// fixed: Require never acquires a lock after a declaration/profile suffix.
type TargetMutationScope struct {
	tx         pgx.Tx
	enrolments map[uuid.UUID]string
	channels   map[string]bool
	complete   bool
}

func (scope *TargetMutationScope) Require(tx pgx.Tx, enrolmentIDs []uuid.UUID) error {
	if scope == nil || !scope.complete || tx == nil || scope.tx != tx {
		return ErrTargetMutationSetChanged
	}
	for _, id := range enrolmentIDs {
		if channel, ok := scope.enrolments[id]; !ok || !scope.channels[channel] {
			return ErrTargetMutationSetChanged
		}
	}
	return nil
}

func LockTargetMutationScope(ctx context.Context, tx pgx.Tx, plan TargetMutationPlan) (*TargetMutationScope, error) {
	if tx == nil {
		return nil, ErrTargetMutationSetChanged
	}
	channels := map[string]bool{}
	discovered := map[uuid.UUID]string{}
	for _, channel := range plan.DeviceChannelIDs {
		if channel == "" {
			return nil, ErrTargetMutationSetChanged
		}
		channels[channel] = true
	}
	for _, id := range plan.EnrolmentIDs {
		var channel string
		if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, id).Scan(&channel); err != nil {
			return nil, err
		}
		discovered[id] = channel
		channels[channel] = true
	}
	ordered := make([]string, 0, len(channels))
	for channel := range channels {
		ordered = append(ordered, channel)
	}
	sort.Strings(ordered)
	if plan.WritesPlatform && len(ordered) != 1 {
		return nil, ErrTargetMutationSetChanged
	}
	for _, channel := range ordered {
		lock := LockDeviceChannel
		if plan.WritesPlatform {
			lock = LockEnrolmentChange
		}
		if err := lock(ctx, tx, channel); err != nil {
			return nil, err
		}
	}
	// Discover all current and requested lineages under the channel barrier.
	// Their sorted advisory prefix precedes identity, physical and enrollment rows.
	lineages := map[string][]byte{}
	suppliedLineages := map[string][]byte{}
	for _, channel := range ordered {
		rows, err := tx.Query(ctx, `SELECT DISTINCT issued.challenge_sha256 FROM mdm_certificate_auth_associations association JOIN mdm_issued_profile_identities issued USING(certificate_sha256) WHERE association.device_channel_id=$1`, channel)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var digest []byte
			if err := rows.Scan(&digest); err != nil {
				rows.Close()
				return nil, err
			}
			lineages[string(digest)] = digest
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	for _, certificate := range plan.CertificateSHA256 {
		if len(certificate) != 32 {
			return nil, ErrEnrolmentRetired
		}
		var digest []byte
		err := tx.QueryRow(ctx, `SELECT challenge_sha256 FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, certificate).Scan(&digest)
		if errors.Is(err, pgx.ErrNoRows) && !plan.RequireIssuedIdentity {
			continue
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrEnrolmentRetired
		}
		if err != nil {
			return nil, err
		}
		lineages[string(digest)] = digest
		suppliedLineages[string(digest)] = digest
	}
	digests := make([][]byte, 0, len(lineages))
	for _, digest := range lineages {
		digests = append(digests, digest)
	}
	sort.Slice(digests, func(i, j int) bool { return bytes.Compare(digests[i], digests[j]) < 0 })
	for _, digest := range digests {
		if err := LockProfileLineage(ctx, tx, digest); err != nil {
			return nil, err
		}
	}
	for _, digest := range suppliedLineages {
		if err := RequireActiveProfileLineage(ctx, tx, digest); err != nil {
			return nil, err
		}
	}
	for _, channel := range ordered {
		// Absence is allowed only for lifecycle provisioning. This helper never
		// creates a device or enrollment; other callers discover existing rows.
		var locked string
		err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_devices WHERE device_channel_id=$1 FOR UPDATE`, channel).Scan(&locked)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
	}
	scope, ids, err := lockScopeEnrolments(ctx, tx, ordered, discovered)
	if err != nil {
		return nil, err
	}
	// UUID order is byte order in PostgreSQL, matching the application discovery.
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, enrolmentManifestLock+id.String()); err != nil {
			return nil, err
		}
	}
	scope.complete = true
	return scope, nil
}

const enrolmentManifestLock = "brewmdm.ddm.enrolment-manifest:"

// LockTargetMutationSet takes the same locks as LockTargetMutationScope, in the
// same order, for a set of existing enrolments. Its statement count does not
// grow with the set, so a change that reaches much of a fleet can use it.
func LockTargetMutationSet(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (*TargetMutationScope, error) {
	if tx == nil {
		return nil, ErrTargetMutationSetChanged
	}
	rows, err := tx.Query(ctx, `SELECT id,device_channel_id FROM mdm_enrolments WHERE id=ANY($1::uuid[])`, enrolments)
	if err != nil {
		return nil, err
	}
	discovered, channels := map[uuid.UUID]string{}, map[string]bool{}
	var id uuid.UUID
	var channel string
	if _, err := pgx.ForEachRow(rows, []any{&id, &channel}, func() error {
		discovered[id], channels[channel] = channel, true
		return nil
	}); err != nil {
		return nil, err
	}
	for _, id := range enrolments {
		if _, ok := discovered[id]; !ok {
			return nil, pgx.ErrNoRows
		}
	}
	ordered := slices.Sorted(maps.Keys(channels))
	keys := make([]string, len(ordered))
	for i, channel := range ordered {
		keys[i] = deviceChannelLock + channel
	}
	if err := lockAdvisoryInOrder(ctx, tx, keys); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT DISTINCT issued.challenge_sha256 FROM mdm_certificate_auth_associations association JOIN mdm_issued_profile_identities issued USING(certificate_sha256) WHERE association.device_channel_id=ANY($1::text[])`, ordered)
	if err != nil {
		return nil, err
	}
	digests, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return nil, err
	}
	slices.SortFunc(digests, bytes.Compare)
	keys = make([]string, len(digests))
	for i, digest := range digests {
		keys[i] = profileLineageLock + hex.EncodeToString(digest)
	}
	if err := lockAdvisoryInOrder(ctx, tx, keys); err != nil {
		return nil, err
	}
	// The C collation is the byte order that every other scope sorts by.
	if _, err := tx.Exec(ctx, `SELECT device_channel_id FROM mdm_devices WHERE device_channel_id=ANY($1::text[]) ORDER BY device_channel_id COLLATE "C" FOR UPDATE`, ordered); err != nil {
		return nil, err
	}
	scope, ids, err := lockScopeEnrolments(ctx, tx, ordered, discovered)
	if err != nil {
		return nil, err
	}
	keys = make([]string, len(ids))
	for i, id := range ids {
		keys[i] = enrolmentManifestLock + id.String()
	}
	if err := lockAdvisoryInOrder(ctx, tx, keys); err != nil {
		return nil, err
	}
	scope.complete = true
	return scope, nil
}

// lockAdvisoryInOrder waits for each key in turn, in the order given.
func lockAdvisoryInOrder(ctx context.Context, tx pgx.Tx, keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(key,0)) FROM (
 SELECT key FROM unnest($1::text[]) WITH ORDINALITY AS target(key,position) ORDER BY position) ordered`, keys)
	return err
}

// lockScopeEnrolments locks every enrolment on the locked channels. It returns
// a scope that is not complete yet, and the enrolments in UUID order.
func lockScopeEnrolments(ctx context.Context, tx pgx.Tx, ordered []string, discovered map[uuid.UUID]string) (*TargetMutationScope, []uuid.UUID, error) {
	scope := &TargetMutationScope{tx: tx, enrolments: map[uuid.UUID]string{}, channels: map[string]bool{}}
	for _, channel := range ordered {
		scope.channels[channel] = true
	}
	// Canonical order: channel advisory, lineage advisory, device row, then
	// enrolment rows FOR NO KEY UPDATE, and only then any device_groups lock.
	// NO KEY UPDATE suffices: scope holders already serialise on the channel
	// lock, and it still conflicts with every enrolment update, FOR SHARE and
	// FOR UPDATE (including a device_channel_id change, a key column). It
	// differs only by admitting FOR KEY SHARE, the foreign-key check of a child
	// insert. Enrolments are never deleted and their keys never change, so such
	// a check always succeeds. Admitting it lets a group writer that holds
	// device_groups FOR UPDATE insert an agentless membership row while a
	// scope holder waits for that group, instead of deadlocking (BMC-0424).
	rows, err := tx.Query(ctx, `SELECT id,device_channel_id FROM mdm_enrolments WHERE device_channel_id=ANY($1::text[]) ORDER BY id FOR NO KEY UPDATE`, ordered)
	if err != nil {
		return nil, nil, err
	}
	ids := []uuid.UUID{}
	for rows.Next() {
		var id uuid.UUID
		var channel string
		if err := rows.Scan(&id, &channel); err != nil {
			rows.Close()
			return nil, nil, err
		}
		scope.enrolments[id] = channel
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, nil, err
	}
	for id, channel := range discovered {
		if scope.enrolments[id] != channel {
			return nil, nil, ErrTargetMutationSetChanged
		}
	}
	return scope, ids, nil
}

// TryLockDeviceChannels is TryLockDeviceChannel for many channels in one
// statement. It returns the channels it locked.
func TryLockDeviceChannels(ctx context.Context, tx pgx.Tx, channels []string) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT channel FROM unnest($2::text[]) AS wanted(channel)
		WHERE pg_try_advisory_xact_lock(hashtextextended($1||channel,0))`, deviceChannelLock, channels)
	if err != nil {
		return nil, err
	}
	locked, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	held := make(map[string]bool, len(locked))
	for _, channel := range locked {
		held[channel] = true
	}
	return held, nil
}

func TryLockDeviceChannel(ctx context.Context, tx pgx.Tx, channel string) (bool, error) {
	var acquired bool
	err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, deviceChannelLock+channel).Scan(&acquired)
	return acquired, err
}
