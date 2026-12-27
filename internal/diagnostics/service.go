// Package diagnostics owns the bounded, expiring diagnostics-level authority.
package diagnostics

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/agentdiagnostics"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/diagnosticsdb"
)

var (
	ErrInvalidInput = errors.New("diagnostics input is invalid")
	ErrForbidden    = errors.New("diagnostics action is forbidden")
	ErrNotFound     = errors.New("diagnostics device was not found")
	ErrUnavailable  = errors.New("diagnostics service is unavailable")
)

type Source string

const (
	SourceDevice  Source = "device"
	SourceGroup   Source = "group"
	SourceFleet   Source = "fleet"
	SourceDefault Source = "default"
)

type Levels struct {
	Daemon      agentdiagnostics.LevelV1
	Containment agentdiagnostics.LevelV1
	RootHelper  agentdiagnostics.LevelV1
}
type Configuration struct {
	Levels    Levels
	IssuedAt  time.Time
	ExpiresAt time.Time
	Source    Source
}

type OverrideEntry struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Levels    Levels    `json:"-"`
	IssuedAt  time.Time `json:"-"`
	ExpiresAt time.Time `json:"-"`
}

type OverridePage struct {
	Groups           []OverrideEntry `json:"groups"`
	Devices          []OverrideEntry `json:"devices"`
	NextGroupCursor  *string         `json:"nextGroupCursor"`
	NextDeviceCursor *string         `json:"nextDeviceCursor"`
}

const groupOverridePageQuery = `SELECT override.group_id, named.name, override.daemon_level, override.containment_level, override.root_helper_level, override.issued_at, override.expires_at
FROM device_group_diagnostics_levels AS override
JOIN device_groups AS named ON named.id = override.group_id
WHERE override.expires_at > $1 AND ($2::uuid IS NULL OR override.group_id > $2::uuid)
ORDER BY override.group_id LIMIT 51`

const deviceOverridePageQuery = `SELECT override.device_id, named.name, override.daemon_level, override.containment_level, override.root_helper_level, override.issued_at, override.expires_at
FROM device_diagnostics_levels AS override
JOIN managed_endpoints AS named ON named.id = override.device_id
WHERE override.expires_at > $1 AND ($2::uuid IS NULL OR override.device_id > $2::uuid)
ORDER BY override.device_id LIMIT 51`

// ListOverrides reads two bounded keyset pages in one authorised snapshot.
// Callers follow each cursor until nil before claiming complete coverage.
func (s *Service) ListOverrides(ctx context.Context, session auth.Session, groupAfter, deviceAfter string) (OverridePage, error) {
	if s == nil || s.pool == nil || ctx == nil || !validOverrideCursor(groupAfter) || !validOverrideCursor(deviceAfter) {
		return OverridePage{}, ErrInvalidInput
	}
	page := OverridePage{Groups: []OverrideEntry{}, Devices: []OverrideEntry{}}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now := s.now().UTC()
		if _, err := current(ctx, tx, session, authz.EndpointUpdateRead, now); err != nil {
			return err
		}
		var err error
		page.Groups, page.NextGroupCursor, err = readOverridePage(ctx, tx, groupOverridePageQuery, groupAfter, now)
		if err != nil {
			return err
		}
		page.Devices, page.NextDeviceCursor, err = readOverridePage(ctx, tx, deviceOverridePageQuery, deviceAfter, now)
		return err
	})
	if err != nil {
		return OverridePage{}, err
	}
	return page, nil
}

func validOverrideCursor(value string) bool {
	if value == "" {
		return true
	}
	return canonicalid.Valid(value)
}

func readOverridePage(ctx context.Context, tx pgx.Tx, query, after string, now time.Time) ([]OverrideEntry, *string, error) {
	var cursor *uuid.UUID
	if after != "" {
		parsed, _ := canonicalid.Read(after)
		cursor = &parsed
	}
	rows, err := tx.Query(ctx, query, now, cursor)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	defer rows.Close()
	items := make([]OverrideEntry, 0, 50)
	for rows.Next() {
		var id uuid.UUID
		var item OverrideEntry
		if err := rows.Scan(&id, &item.Name, &item.Levels.Daemon, &item.Levels.Containment, &item.Levels.RootHelper, &item.IssuedAt, &item.ExpiresAt); err != nil {
			return nil, nil, ErrUnavailable
		}
		if !validLevels(item.Levels) || !item.ExpiresAt.After(item.IssuedAt) {
			return nil, nil, ErrUnavailable
		}
		item.ID = id.String()
		items = append(items, item)
	}
	if rows.Err() != nil {
		return nil, nil, ErrUnavailable
	}
	if len(items) > 50 {
		items = items[:50]
		cursor := items[len(items)-1].ID
		return items, &cursor, nil
	}
	return items, nil, nil
}

type Service struct {
	pool     *pgxpool.Pool
	appender audit.Appender
	// now is the node's own clock. It stamps when a raised log level expires
	// and judges it on read, so skew between nodes ends the level early or late
	// by the same amount. A level lasts at most a day and only adds logging.
	now func() time.Time
}

func NewService(pool *pgxpool.Pool, appender audit.Appender) *Service {
	return &Service{pool: pool, appender: appender, now: time.Now}
}
func validLevels(v Levels) bool {
	return agentdiagnostics.ValidLevelV1(v.Daemon) && agentdiagnostics.ValidLevelV1(v.Containment) && agentdiagnostics.ValidLevelV1(v.RootHelper)
}
func validDuration(v uint64) bool {
	return v >= 1 && v <= agentdiagnostics.AgentDiagnosticsV1MaximumRaisedLevelSeconds
}
func defaultConfiguration(now time.Time) Configuration {
	return Configuration{Levels: Levels{agentdiagnostics.DefaultLevelV1, agentdiagnostics.DefaultLevelV1, agentdiagnostics.DefaultLevelV1}, IssuedAt: now, ExpiresAt: now.Add(time.Duration(agentdiagnostics.AgentDiagnosticsV1MaximumRaisedLevelSeconds) * time.Second), Source: SourceDefault}
}
func (s *Service) Resolve(ctx context.Context, deviceID string) (Configuration, error) {
	id, e := canonicalid.Read(deviceID)
	if s == nil || s.pool == nil || ctx == nil || e != nil {
		return Configuration{}, ErrInvalidInput
	}
	now := s.now().UTC()
	c := defaultConfiguration(now)
	row, err := diagnosticsdb.New(s.pool).ResolveDiagnosticsLevels(ctx, diagnosticsdb.ResolveDiagnosticsLevelsParams{DeviceID: pgconv.UUID(id), ObservedAt: pgconv.Timestamptz(now.UTC())})
	if errors.Is(err, pgx.ErrNoRows) {
		return c, nil
	}
	if err != nil || !row.IssuedAt.Valid || !row.ExpiresAt.Valid {
		return Configuration{}, ErrUnavailable
	}
	c = Configuration{
		Levels:   Levels{Daemon: agentdiagnostics.LevelV1(row.DaemonLevel), Containment: agentdiagnostics.LevelV1(row.ContainmentLevel), RootHelper: agentdiagnostics.LevelV1(row.RootHelperLevel)},
		IssuedAt: row.IssuedAt.Time.UTC(), ExpiresAt: row.ExpiresAt.Time.UTC(), Source: Source(row.Source),
	}
	if !validLevels(c.Levels) || !c.ExpiresAt.After(c.IssuedAt) {
		return Configuration{}, ErrUnavailable
	}
	if c.Source != SourceDevice && c.Source != SourceGroup && c.Source != SourceFleet {
		return Configuration{}, ErrUnavailable
	}
	return c, nil
}
func (s *Service) SetFleet(ctx context.Context, session auth.Session, levels Levels, seconds uint64) error {
	return s.set(ctx, session, nil, levels, seconds)
}
func (s *Service) SetDevice(ctx context.Context, session auth.Session, deviceID string, levels Levels, seconds uint64) error {
	id, e := canonicalid.Read(deviceID)
	if e != nil {
		return ErrInvalidInput
	}
	return s.set(ctx, session, &id, levels, seconds)
}
func (s *Service) SetGroup(ctx context.Context, session auth.Session, groupID string, levels Levels, seconds uint64) error {
	id, e := canonicalid.Read(groupID)
	if e != nil {
		return ErrInvalidInput
	}
	if s == nil || s.pool == nil || s.appender == nil || ctx == nil || !validLevels(levels) || !validDuration(seconds) {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now := s.now().UTC()
		actor, e := fresh(ctx, tx, session, authz.DiagnosticsManage, now, devicescope.Target{Kind: devicescope.TargetGroup, ID: id})
		if e != nil {
			return e
		}
		queries := diagnosticsdb.New(tx)
		exists, e := queries.DiagnosticsGroupExists(ctx, pgconv.UUID(id))
		if e != nil {
			return ErrUnavailable
		}
		if !exists {
			return ErrNotFound
		}
		expires := now.Add(time.Duration(seconds) * time.Second) // #nosec G115 -- validDuration bounds seconds to the protocol maximum.
		if e = queries.UpsertGroupDiagnosticsLevels(ctx, diagnosticsdb.UpsertGroupDiagnosticsLevelsParams{GroupID: pgconv.UUID(id), DaemonLevel: string(levels.Daemon), ContainmentLevel: string(levels.Containment), RootHelperLevel: string(levels.RootHelper), IssuedAt: pgconv.Timestamptz(now.UTC()), ExpiresAt: pgconv.Timestamptz(expires.UTC()), SetByUserID: pgconv.UUID(actor)}); e != nil {
			return ErrUnavailable
		}
		if auth.RecordAgentResource(ctx, tx, id.String()) != nil {
			return ErrUnavailable
		}
		return s.appendGroupMutationAudit(ctx, tx, actor, id, audit.DiagnosticsLevelsSet, now)
	})
}
func (s *Service) set(ctx context.Context, session auth.Session, device *uuid.UUID, levels Levels, seconds uint64) error {
	if s == nil || s.pool == nil || s.appender == nil || ctx == nil || !validLevels(levels) || !validDuration(seconds) {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now := s.now().UTC()
		var targets []devicescope.Target
		if device != nil {
			targets = []devicescope.Target{{Kind: devicescope.TargetEndpoint, ID: *device}}
		}
		actor, e := fresh(ctx, tx, session, authz.DiagnosticsManage, now, targets...)
		if e != nil {
			return e
		}
		expires := now.Add(time.Duration(seconds) * time.Second) // #nosec G115 -- validDuration bounds seconds to 86400.
		queries := diagnosticsdb.New(tx)
		if device == nil {
			e = queries.UpsertFleetDiagnosticsLevels(ctx, diagnosticsdb.UpsertFleetDiagnosticsLevelsParams{
				DaemonLevel: string(levels.Daemon), ContainmentLevel: string(levels.Containment), RootHelperLevel: string(levels.RootHelper),
				IssuedAt: pgconv.Timestamptz(now.UTC()), ExpiresAt: pgconv.Timestamptz(expires.UTC()), SetByUserID: pgconv.UUID(actor),
			})
		} else {
			exists, lookupErr := queries.ActiveDiagnosticsDeviceExists(ctx, pgconv.UUID(*device))
			e = lookupErr
			if e != nil {
				return ErrUnavailable
			}
			if !exists {
				return ErrNotFound
			}
			e = queries.UpsertDeviceDiagnosticsLevels(ctx, diagnosticsdb.UpsertDeviceDiagnosticsLevelsParams{
				DeviceID: pgconv.UUID(*device), DaemonLevel: string(levels.Daemon), ContainmentLevel: string(levels.Containment), RootHelperLevel: string(levels.RootHelper),
				IssuedAt: pgconv.Timestamptz(now.UTC()), ExpiresAt: pgconv.Timestamptz(expires.UTC()), SetByUserID: pgconv.UUID(actor),
			})
		}
		if e != nil {
			return ErrUnavailable
		}
		if e = recordDeviceEffect(ctx, tx, device); e != nil {
			return e
		}
		return s.appendMutationAudit(ctx, tx, actor, device, audit.DiagnosticsLevelsSet, now)
	})
}
func (s *Service) ClearFleet(ctx context.Context, session auth.Session) error {
	return s.clear(ctx, session, nil)
}
func (s *Service) ClearDevice(ctx context.Context, session auth.Session, deviceID string) error {
	id, e := canonicalid.Read(deviceID)
	if e != nil {
		return ErrInvalidInput
	}
	return s.clear(ctx, session, &id)
}
func (s *Service) ClearGroup(ctx context.Context, session auth.Session, groupID string) error {
	id, e := canonicalid.Read(groupID)
	if e != nil || s == nil || s.pool == nil || s.appender == nil || ctx == nil {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now := s.now().UTC()
		actor, e := fresh(ctx, tx, session, authz.DiagnosticsManage, now, devicescope.Target{Kind: devicescope.TargetGroup, ID: id})
		if e != nil {
			return e
		}
		queries := diagnosticsdb.New(tx)
		exists, e := queries.DiagnosticsGroupExists(ctx, pgconv.UUID(id))
		if e != nil {
			return ErrUnavailable
		}
		if !exists {
			return ErrNotFound
		}
		if e = queries.DeleteGroupDiagnosticsLevels(ctx, pgconv.UUID(id)); e != nil {
			return ErrUnavailable
		}
		if auth.RecordAgentResource(ctx, tx, id.String()) != nil {
			return ErrUnavailable
		}
		return s.appendGroupMutationAudit(ctx, tx, actor, id, audit.DiagnosticsLevelsCleared, now)
	})
}
func (s *Service) clear(ctx context.Context, session auth.Session, device *uuid.UUID) error {
	if s == nil || s.pool == nil || s.appender == nil || ctx == nil {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now := s.now().UTC()
		var targets []devicescope.Target
		if device != nil {
			targets = []devicescope.Target{{Kind: devicescope.TargetEndpoint, ID: *device}}
		}
		actor, e := fresh(ctx, tx, session, authz.DiagnosticsManage, now, targets...)
		if e != nil {
			return e
		}
		queries := diagnosticsdb.New(tx)
		if device == nil {
			e = queries.DeleteFleetDiagnosticsLevels(ctx)
		} else {
			e = queries.DeleteDeviceDiagnosticsLevels(ctx, pgconv.UUID(*device))
		}
		if e != nil {
			return ErrUnavailable
		}
		if e = recordDeviceEffect(ctx, tx, device); e != nil {
			return e
		}
		return s.appendMutationAudit(ctx, tx, actor, device, audit.DiagnosticsLevelsCleared, now)
	})
}
func (s *Service) Fleet(ctx context.Context, session auth.Session) (Configuration, error) {
	if e := s.readAuthorized(ctx, session); e != nil {
		return Configuration{}, e
	}
	return s.fleet(ctx)
}
func (s *Service) Device(ctx context.Context, session auth.Session, id string) (Configuration, error) {
	if e := s.readAuthorized(ctx, session); e != nil {
		return Configuration{}, e
	}
	return s.Resolve(ctx, id)
}
func (s *Service) Group(ctx context.Context, session auth.Session, id string) (Configuration, error) {
	if e := s.readAuthorized(ctx, session); e != nil {
		return Configuration{}, e
	}
	groupID, e := canonicalid.Read(id)
	if e != nil {
		return Configuration{}, ErrInvalidInput
	}
	now := s.now().UTC()
	row, e := diagnosticsdb.New(s.pool).ResolveGroupDiagnosticsLevels(ctx, diagnosticsdb.ResolveGroupDiagnosticsLevelsParams{GroupID: pgconv.UUID(groupID), ObservedAt: pgconv.Timestamptz(now.UTC())})
	if errors.Is(e, pgx.ErrNoRows) {
		return defaultConfiguration(now), nil
	}
	if e != nil || !row.IssuedAt.Valid || !row.ExpiresAt.Valid {
		return Configuration{}, ErrUnavailable
	}
	configuration := Configuration{Levels: Levels{Daemon: agentdiagnostics.LevelV1(row.DaemonLevel), Containment: agentdiagnostics.LevelV1(row.ContainmentLevel), RootHelper: agentdiagnostics.LevelV1(row.RootHelperLevel)}, IssuedAt: row.IssuedAt.Time.UTC(), ExpiresAt: row.ExpiresAt.Time.UTC(), Source: SourceGroup}
	if !validLevels(configuration.Levels) || !configuration.ExpiresAt.After(configuration.IssuedAt) {
		return Configuration{}, ErrUnavailable
	}
	return configuration, nil
}
func (s *Service) fleet(ctx context.Context) (Configuration, error) {
	now := s.now().UTC()
	c := defaultConfiguration(now)
	row, e := diagnosticsdb.New(s.pool).ResolveFleetDiagnosticsLevels(ctx, pgconv.Timestamptz(now.UTC()))
	if errors.Is(e, pgx.ErrNoRows) {
		return c, nil
	}
	if e != nil || !row.IssuedAt.Valid || !row.ExpiresAt.Valid {
		return Configuration{}, ErrUnavailable
	}
	c = Configuration{
		Levels:   Levels{Daemon: agentdiagnostics.LevelV1(row.DaemonLevel), Containment: agentdiagnostics.LevelV1(row.ContainmentLevel), RootHelper: agentdiagnostics.LevelV1(row.RootHelperLevel)},
		IssuedAt: row.IssuedAt.Time.UTC(), ExpiresAt: row.ExpiresAt.Time.UTC(), Source: SourceFleet,
	}
	if !validLevels(c.Levels) || !c.ExpiresAt.After(c.IssuedAt) || c.Source != SourceFleet {
		return Configuration{}, ErrUnavailable
	}
	return c, nil
}

func (s *Service) readAuthorized(ctx context.Context, session auth.Session) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		_, e := current(ctx, tx, session, authz.EndpointUpdateRead, s.now().UTC())
		return e
	})
}
func current(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, now time.Time) (uuid.UUID, error) {
	if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, capability); err != nil {
		return uuid.Nil, ErrForbidden
	}
	return canonicalid.Read(session.UserID)
}

// fresh resolves the write authority: a browser session covering targets (or
// fleet-wide when targets is empty), or an admitted agent grant issued by an
// Owner, rechecked in this transaction with the token and issuer share-locked
// until commit.
func fresh(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, now time.Time, targets ...devicescope.Target) (uuid.UUID, error) {
	if session.AgentGrant != nil {
		u, e := canonicalid.Read(session.UserID)
		if e != nil || auth.RequireAgentGrant(ctx, tx, session, capability, true) != nil {
			return uuid.Nil, ErrForbidden
		}
		return u, nil
	}
	u, e := canonicalid.Read(session.UserID)
	sid, se := canonicalid.Read(session.ID)
	if e != nil || se != nil || session.Scope != authz.GeneralSession {
		return uuid.Nil, ErrForbidden
	}
	if len(targets) == 0 {
		if auth.RequireFleetSessionCapability(ctx, tx, u, sid, now, capability, false) != nil {
			return uuid.Nil, ErrForbidden
		}
		return u, nil
	}
	if auth.RequireTargetedSessionCapability(ctx, tx, u, sid, now, capability, false, targets...) != nil {
		return uuid.Nil, ErrForbidden
	}
	return u, nil
}

// recordDeviceEffect links an agent use to the device whose override it
// changed. The fleet default has no resource ID: its audit event, which the
// appender links to the use, is the record.
func recordDeviceEffect(ctx context.Context, tx pgx.Tx, device *uuid.UUID) error {
	if device == nil {
		return nil
	}
	if auth.RecordAgentResource(ctx, tx, device.String()) != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) appendMutationAudit(ctx context.Context, tx pgx.Tx, actor uuid.UUID, device *uuid.UUID, mutation audit.DiagnosticsLevelMutation, now time.Time) error {
	scope := audit.DiagnosticsLevelScopeFleet
	deviceID := ""
	if device != nil {
		scope = audit.DiagnosticsLevelScopeDevice
		deviceID = device.String()
	}
	entry, err := audit.NewDiagnosticsLevelsChanged(actor.String(), deviceID, scope, mutation, now)
	if err != nil || s.appender.Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *Service) appendGroupMutationAudit(ctx context.Context, tx pgx.Tx, actor, group uuid.UUID, mutation audit.DiagnosticsLevelMutation, now time.Time) error {
	entry, err := audit.NewDiagnosticsLevelsChanged(actor.String(), group.String(), audit.DiagnosticsLevelScopeGroup, mutation, now)
	if err != nil || s.appender.Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}
