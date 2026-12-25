package runtimesettings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/timezone"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ReadCapability and WriteCapability gate the Owner view and update. Runtime
// settings are instance governance, like the stated retention policy.
const (
	ReadCapability  = authz.GovernanceRead
	WriteCapability = authz.GovernanceMutate
)

// Store is the Postgres-backed Source and the Owner read and update service.
type Store struct {
	pool     *pgxpool.Pool
	registry *Registry
}

// NewStore returns a store over registry, normally Shipped.
func NewStore(pool *pgxpool.Pool, registry *Registry) *Store {
	return &Store{pool: pool, registry: registry}
}

// Lookup implements Source: the stored value of a registered key, if any.
func (s *Store) Lookup(ctx context.Context, key string) (json.RawMessage, bool, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, false, ErrUnavailable
	}
	if _, ok := s.registry.Lookup(key); !ok {
		return nil, false, ErrUnknownSetting
	}
	var value []byte
	err := s.pool.QueryRow(ctx, `SELECT value FROM runtime_settings WHERE key = $1`, key).Scan(&value)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, ErrUnavailable
	}
	if isFollowsDefaultMarker(value) {
		return nil, false, nil
	}
	return value, true, nil
}

// InTx is a Source that reads through the caller's transaction. A handler
// that reads a setting while it holds a transaction must use it: a second pool
// connection taken under a held one can exhaust a small pool and wait forever.
// The read runs in a savepoint, so a failed read never aborts the caller's
// transaction; the setting's default then applies through Get.
func (s *Store) InTx(tx pgx.Tx) Source {
	return txSource{store: s, tx: tx}
}

type txSource struct {
	store *Store
	tx    pgx.Tx
	// at is the past time to read at; nil reads the current value.
	at *time.Time
}

func (source txSource) Lookup(ctx context.Context, key string) (json.RawMessage, bool, error) {
	if source.store == nil || source.tx == nil || ctx == nil {
		return nil, false, ErrUnavailable
	}
	if _, ok := source.store.registry.Lookup(key); !ok {
		return nil, false, ErrUnknownSetting
	}
	savepoint, err := source.tx.Begin(ctx)
	if err != nil {
		return nil, false, ErrUnavailable
	}
	var value []byte
	if source.at == nil {
		err = savepoint.QueryRow(ctx, `SELECT value FROM runtime_settings WHERE key = $1`, key).Scan(&value)
	} else {
		value, err = valueAt(ctx, savepoint, key, *source.at)
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		_ = savepoint.Rollback(ctx)
		return nil, false, ErrUnavailable
	}
	if commitErr := savepoint.Commit(ctx); commitErr != nil {
		return nil, false, ErrUnavailable
	}
	if errors.Is(err, pgx.ErrNoRows) || isFollowsDefaultMarker(value) {
		return nil, false, nil
	}
	return value, true, nil
}

// InTxAt is InTx as the settings stood at a past time. A setting changed since
// then reads as the value recorded before the first later change. Agent
// values are stored separately from the audit event. A fact that is no longer
// retained leaves the past value unknown, which is ErrUnavailable.
func (s *Store) InTxAt(tx pgx.Tx, at time.Time) Source {
	return txSource{store: s, tx: tx, at: &at}
}

func valueAt(ctx context.Context, tx pgx.Tx, key string, at time.Time) ([]byte, error) {
	var value []byte
	var changedSince bool
	if err := tx.QueryRow(ctx, `SELECT value, updated_at > $2 FROM runtime_settings WHERE key = $1`, key, at).Scan(&value, &changedSince); err != nil || !changedSince {
		return value, err
	}
	var before []byte
	err := tx.QueryRow(ctx, `SELECT COALESCE(v.before_value, e.data->'before') FROM audit_events e
LEFT JOIN runtime_setting_agent_change_values v ON v.event_id=e.id
WHERE e.event_type = $1 AND e.data->>'key' = $2 AND e.occurred_at > $3
ORDER BY (e.data->>'revision')::bigint
LIMIT 1`, string(audit.RuntimeSettingChanged), key, at).Scan(&before)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && before == nil {
		return nil, ErrUnavailable
	}
	return before, err
}

// ReadInTx reads the stored values of keys through the caller's transaction in
// one query and answers a Source over exactly those keys. It is for a reader
// that needs several settings on every request; like InTx it runs in a
// savepoint, so a failed read never aborts the caller's transaction.
func (s *Store) ReadInTx(ctx context.Context, tx pgx.Tx, keys ...string) (Source, error) {
	if s == nil || tx == nil || ctx == nil {
		return nil, ErrUnavailable
	}
	for _, key := range keys {
		if _, ok := s.registry.Lookup(key); !ok {
			return nil, ErrUnknownSetting
		}
	}
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	stored, err := readStoredValues(ctx, savepoint, keys)
	if err != nil {
		_ = savepoint.Rollback(ctx)
		return nil, ErrUnavailable
	}
	if err := savepoint.Commit(ctx); err != nil {
		return nil, ErrUnavailable
	}
	read := readSource{}
	for _, key := range keys {
		read[key] = stored[key]
	}
	return read, nil
}

// read is ReadInTx through the pool, for a reader that holds no transaction.
func (s *Store) read(ctx context.Context, keys ...string) (Source, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrUnavailable
	}
	for _, key := range keys {
		if _, ok := s.registry.Lookup(key); !ok {
			return nil, ErrUnknownSetting
		}
	}
	stored, err := readStoredValues(ctx, s.pool, keys)
	if err != nil {
		return nil, ErrUnavailable
	}
	read := readSource{}
	for _, key := range keys {
		read[key] = stored[key]
	}
	return read, nil
}

type queryer interface {
	Query(ctx context.Context, sql string, arguments ...any) (pgx.Rows, error)
}

func readStoredValues(ctx context.Context, database queryer, keys []string) (map[string]json.RawMessage, error) {
	rows, err := database.Query(ctx, `SELECT key, value FROM runtime_settings WHERE key = ANY($1::text[])`, keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	stored := make(map[string]json.RawMessage, len(keys))
	for rows.Next() {
		var key string
		var value []byte
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		if !isFollowsDefaultMarker(value) {
			stored[key] = value
		}
	}
	return stored, rows.Err()
}

// readSource is the keys one ReadInTx read; a nil value is a key with nothing
// stored. A key it did not read is unavailable, never the default.
type readSource map[string]json.RawMessage

func (source readSource) Lookup(_ context.Context, key string) (json.RawMessage, bool, error) {
	value, read := source[key]
	if !read {
		return nil, false, ErrUnavailable
	}
	return value, value != nil, nil
}

// SettingView is one setting as an Owner reads it.
type SettingView struct {
	Key         string  `json:"key"`
	Group       string  `json:"group"`
	GroupLabel  string  `json:"groupLabel"`
	Label       string  `json:"label"`
	Description string  `json:"description"`
	Effect      *string `json:"effect"`
	// Scope is who or what the value covers; Applies is when a saved change
	// takes effect.
	Scope     *string `json:"scope"`
	Applies   *string `json:"applies"`
	Kind      Kind    `json:"kind"`
	Unit      *string `json:"unit"`
	Minimum   *int64  `json:"minimum"`
	Maximum   *int64  `json:"maximum"`
	MaxItems  *int    `json:"maxItems"`
	MaxLength *int    `json:"maxLength"`
	// AtMostSetting and AtLeastSetting name the setting this one's value may
	// never exceed or fall below; null when it is in no ordered pair.
	AtMostSetting  *string         `json:"atMostSetting"`
	AtLeastSetting *string         `json:"atLeastSetting"`
	Default        json.RawMessage `json:"default"`
	Value          json.RawMessage `json:"value"`
	IsDefault      bool            `json:"isDefault"`
	// FollowsDefault is true when the value is the product default because
	// nothing is stored or the setting was reset, so a later release's new
	// default reaches it. False for an explicit choice, even one equal to the
	// default today.
	FollowsDefault bool `json:"followsDefault"`
	// SavedValueIgnored is true when an explicit value is saved but is not in
	// force, because this release does not accept it or it is out of order with
	// the setting it is ordered with. Value shows the product default. Push
	// signing refuses to send to a default that the Owner did not select.
	SavedValueIgnored bool       `json:"savedValueIgnored"`
	Revision          int64      `json:"revision"`
	UpdatedAt         *time.Time `json:"updatedAt"`
	UpdatedBy         *string    `json:"updatedBy"`
	// Ownership is set once an apply from Git has set this value. OwnershipID
	// names the resource for an Owner's suspension.
	Ownership   *codeownership.Metadata `json:"ownership,omitempty"`
	OwnershipID *string                 `json:"ownershipResourceId,omitempty"`
}

// OwnerView is every registered setting with its effective value, and whether
// the reading session may change them.
type OwnerView struct {
	Settings []SettingView `json:"settings"`
	// Notices says, by setting key, what elsewhere on the server stops a setting
	// from working. Only settings with something to say are present.
	Notices        map[string]string `json:"notices"`
	WriteAvailable bool              `json:"writeAvailable"`
}

type storedRow struct {
	value     json.RawMessage
	revision  int64
	updatedAt time.Time
	updatedBy uuid.UUID
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func optionalInt(value int) *int {
	if value == 0 {
		return nil
	}
	return &value
}

func view(definition *Definition, row *storedRow) SettingView {
	out := SettingView{
		Key: definition.Key, Group: definition.Group, GroupLabel: definition.GroupLabel,
		Label: definition.Label, Description: definition.Description, Effect: optionalString(definition.Effect),
		Scope: optionalString(definition.Scope), Applies: optionalString(definition.Applies),
		Kind: definition.Kind, Unit: optionalString(definition.Unit), Minimum: definition.Minimum, Maximum: definition.Maximum,
		MaxItems: optionalInt(definition.MaxItems), MaxLength: optionalInt(definition.MaxLength),
		Default: definition.Default(), Value: definition.Default(),
	}
	if definition.atMost != nil {
		out.AtMostSetting = &definition.atMost.Key
	}
	if definition.atLeast != nil {
		out.AtLeastSetting = &definition.atLeast.Key
	}
	out.FollowsDefault = true
	if row != nil {
		out.Revision = row.revision
		at := row.updatedAt.UTC()
		by := row.updatedBy.String()
		out.UpdatedAt, out.UpdatedBy = &at, &by
		if isFollowsDefaultMarker(row.value) {
			out.FollowsDefault = true
		} else if canonical, err := definition.Canonical(row.value); err == nil {
			out.Value, out.FollowsDefault = canonical, false
		} else {
			// A stored value this release no longer accepts is not in force.
			out.FollowsDefault, out.SavedValueIgnored = false, true
		}
	}
	out.IsDefault = definition.IsDefault(out.Value)
	return out
}

func readRows(ctx context.Context, tx pgx.Tx) (map[string]*storedRow, error) {
	rows, err := tx.Query(ctx, `SELECT key, value, revision, updated_at, updated_by_user_id FROM runtime_settings WHERE key <> ALL($1::text[])`, sealedRowKeys)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	out := map[string]*storedRow{}
	for rows.Next() {
		var key string
		row := &storedRow{}
		if err := rows.Scan(&key, &row.value, &row.revision, &row.updatedAt, &row.updatedBy); err != nil {
			return nil, ErrUnavailable
		}
		out[key] = row
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return out, nil
}

// OwnerView reads every setting under governance.read. WriteAvailable says
// whether the same browser session holds governance.mutate.
func (s *Store) OwnerView(ctx context.Context, session auth.Session) (OwnerView, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return OwnerView{}, ErrUnavailable
	}
	var result OwnerView
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, ReadCapability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		stored, err := readRows(ctx, tx)
		if err != nil {
			return err
		}
		definitions := s.registry.Definitions()
		result.Settings = make([]SettingView, 0, len(definitions))
		for _, definition := range definitions {
			setting := view(definition, stored[definition.Key])
			// A stored pair out of order is not in force (GetOrdered), so the
			// view shows what is.
			if partner := definition.partner(); partner != nil && !definition.orderedWith(setting.Value, view(partner, stored[partner.Key]).Value) {
				setting.Value, setting.IsDefault = definition.Default(), true
				setting.SavedValueIgnored = !setting.FollowsDefault
			}
			result.Settings = append(result.Settings, setting)
		}
		owned, err := tx.Query(ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_class = $1`, SettingResourceClass)
		if err != nil {
			return ErrUnavailable
		}
		ids, err := pgx.CollectRows(owned, pgx.RowTo[uuid.UUID])
		if err != nil {
			return ErrUnavailable
		}
		for i := range result.Settings {
			if slices.Contains(ids, SettingResourceID(result.Settings[i].Key)) {
				if err := result.Settings[i].readOwnership(ctx, tx); err != nil {
					return err
				}
			}
		}
		if result.Notices, err = s.notices(ctx, tx, session, now); err != nil {
			return ErrUnavailable
		}
		result.WriteAvailable = writeAvailable(ctx, tx, session, now)
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			return OwnerView{}, ErrForbidden
		}
		return OwnerView{}, ErrUnavailable
	}
	return result, nil
}

// notices reads the conflicts of the registered settings. Profiles are named only
// to a reader who may see them.
func (s *Store) notices(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) (map[string]string, error) {
	out := map[string]string{}
	if _, ok := s.registry.Lookup(ADEDeviceNameTemplate.Key()); ok && session.UserID != "" {
		restricted, err := secrettarget.NameRestricted(ctx, tx, session.UserID, true)
		if err != nil {
			return nil, err
		}
		if restricted {
			out[ADEDeviceNameTemplate.Key()] = secrettarget.AccessFieldHint
		}
	}
	if _, registered := s.registry.Lookup(ADEDefaultTimeZone.Key()); !registered {
		return out, nil
	}
	err := auth.RequireActorSecondaryRead(ctx, tx, session, now, authz.GovernanceRead, authz.FleetRead, false)
	if err != nil && !errors.Is(err, auth.ErrSessionUnavailable) {
		return nil, err
	}
	conflict, err := timezone.Conflict(ctx, tx, err == nil)
	if err != nil {
		return nil, err
	}
	if conflict != "" {
		out[ADEDefaultTimeZone.Key()] = conflict
	}
	return out, nil
}

func browserSession(session auth.Session) (uuid.UUID, uuid.UUID, bool) {
	if session.AgentGrant != nil || session.ReadGrant != nil || session.Scope != authz.GeneralSession {
		return uuid.Nil, uuid.Nil, false
	}
	userID, userErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if userErr != nil || sessionErr != nil {
		return uuid.Nil, uuid.Nil, false
	}
	return userID, sessionID, true
}

func writeAvailable(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) bool {
	principal, err := auth.ObserveActorPrincipal(ctx, tx, session, now)
	if err != nil {
		return false
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal, TokenUse: session.AgentUseID()}, auth.OperationFor("runtimesettings.write", WriteCapability))
	return err == nil && decision.Result == auth.Permit
}

// followsDefaultMarker is the stored value of a setting an Owner has reset: the
// row stays, so its revision keeps counting and a write made before the reset
// can never land after it, but the setting follows the shipped default again.
// An array holding an array is no valid value of any setting kind, registration
// refuses a definition that would accept it, and an older release that does not know the marker
// reads the shipped default too.
var followsDefaultMarker = json.RawMessage("[[]]")

func isFollowsDefaultMarker(value []byte) bool {
	return bytes.Equal(bytes.TrimSpace(value), followsDefaultMarker)
}

// Update stores value for key when expectedRevision is still current (0 for
// a setting that has never been saved). The capability check, the write and
// the audit fact share one transaction. Browser or agent authority is checked
// against the same capability. A value that would put an
// ordered pair out of order is ErrOutOfOrder; a stale revision is reported
// first, since the caller has not seen the current values. Saving a value makes
// it an explicit choice, even when it equals the shipped default.
func (s *Store) Update(ctx context.Context, session auth.Session, key string, value json.RawMessage, expectedRevision int64) (SettingView, error) {
	return s.write(ctx, session, key, value, false, expectedRevision)
}

// Reset returns key to following the shipped default, under the same checks as
// Update: the revision moves on, so an edit made before the reset is stale, and
// the change is audited. A setting already following the default is returned
// unchanged and writes nothing.
func (s *Store) Reset(ctx context.Context, session auth.Session, key string, expectedRevision int64) (SettingView, error) {
	return s.write(ctx, session, key, nil, true, expectedRevision)
}

func (s *Store) write(ctx context.Context, session auth.Session, key string, value json.RawMessage, reset bool, expectedRevision int64) (SettingView, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return SettingView{}, ErrUnavailable
	}
	userID, sessionID, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return SettingView{}, ErrForbidden
	}
	definition, found := s.registry.Lookup(key)
	if !found {
		return SettingView{}, ErrUnknownSetting
	}
	if expectedRevision < 0 {
		return SettingView{}, ErrInvalidValue
	}
	canonical := definition.Default()
	if !reset {
		var err error
		if canonical, err = definition.Canonical(value); err != nil {
			return SettingView{}, ErrInvalidValue
		}
	}
	var result SettingView
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if key == ADEDeviceNameTemplate.Key() {
			if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
				return ErrUnavailable
			}
		}
		// Serialise writers of one key on its row, or on the advisory lock of
		// a key that has no row yet, so the revision and the audit fact's
		// "before" describe the value actually replaced. A setting in an
		// ordered pair takes both locks, in one order, so two writers cannot
		// each check against the other's old value. Take them before the
		// person's row: an apply from Git holds them before it reads its actor,
		// so the other order deadlocks when one person does both at once.
		locks := []string{key}
		partner := definition.partner()
		if partner != nil {
			locks = append(locks, partner.Key)
			slices.Sort(locks)
		}
		for _, lock := range locks {
			if err := lockSetting(ctx, tx, lock); err != nil {
				return err
			}
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if session.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, WriteCapability, true)
		} else {
			err = auth.RequireSessionCapability(ctx, tx, userID, sessionID, now, WriteCapability)
		}
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		if err := requireNameTemplateAccess(ctx, tx, key, userID); err != nil {
			return err
		}
		if !reset {
			if err := checkAgainstState(ctx, tx, definition, canonical); err != nil {
				return err
			}
		}
		if definition == MDMPushSigningEndpoint.Definition() {
			// Governance mutation alone also admits Admins. Only a confirmed
			// Owner (or an Owner's agent credential) may change where the
			// deployment sends its signing bearer.
			if session.AgentGrant != nil {
				if err := auth.RequireAgentOwnerGrant(ctx, tx, session, WriteCapability, true); err != nil {
					if errors.Is(err, auth.ErrSessionUnavailable) {
						return ErrForbidden
					}
					return ErrUnavailable
				}
			} else {
				if err := auth.RequireOwnerSession(ctx, tx, session.UserID, session.ID); err != nil {
					if errors.Is(err, auth.ErrOwnerSessionForbidden) || errors.Is(err, auth.ErrOwnerSessionUnavailable) {
						return ErrForbidden
					}
					return ErrUnavailable
				}
				if err := auth.RequireFreshGeneralSession(ctx, tx, userID, sessionID, now); err != nil {
					return ErrForbidden
				}
			}
		}
		if err := codeownership.RequireBrowserMutableTx(ctx, tx, SettingResourceClass, SettingResourceID(key)); err != nil {
			return err
		}
		before := definition.Default()
		beforeFollowsDefault := true
		var current int64
		var stored []byte
		var storedBy uuid.UUID
		var storedAt time.Time
		err = tx.QueryRow(ctx, `SELECT value, revision, updated_by_user_id, updated_at FROM runtime_settings WHERE key = $1 FOR UPDATE`, key).Scan(&stored, &current, &storedBy, &storedAt)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			current = 0
		case err != nil:
			return ErrUnavailable
		default:
			beforeFollowsDefault = isFollowsDefaultMarker(stored)
			if prior, priorErr := definition.Canonical(stored); priorErr == nil {
				before = prior
			}
		}
		if current != expectedRevision {
			return ErrConflict
		}
		if reset && beforeFollowsDefault {
			// Nothing to undo: the revision the caller holds is current and
			// the setting already follows the default.
			row := (*storedRow)(nil)
			if current > 0 {
				row = &storedRow{value: followsDefaultMarker, revision: current, updatedAt: storedAt, updatedBy: storedBy}
			}
			result = view(definition, row)
			return result.readOwnership(ctx, tx)
		}
		if partner != nil {
			held := partner.Default()
			var partnerStored []byte
			err := tx.QueryRow(ctx, `SELECT value FROM runtime_settings WHERE key = $1`, partner.Key).Scan(&partnerStored)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return ErrUnavailable
			}
			if accepted, acceptedErr := partner.Canonical(partnerStored); err == nil && acceptedErr == nil {
				held = accepted
			}
			if !definition.orderedWith(canonical, held) {
				return ErrOutOfOrder
			}
		}
		next := current + 1
		at := now.UTC().Truncate(time.Microsecond)
		persisted := []byte(canonical)
		if reset {
			persisted = followsDefaultMarker
		}
		var prior secrettarget.NameProtection
		if key == ADEDeviceNameTemplate.Key() {
			prior, err = secrettarget.ReadNameProtection(ctx, tx)
			if err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO runtime_settings(key, value, revision, updated_by_user_id, updated_by_session_id, updated_at, agent_use_id)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, revision = EXCLUDED.revision,
	updated_by_user_id = EXCLUDED.updated_by_user_id, updated_by_session_id = EXCLUDED.updated_by_session_id, updated_at = EXCLUDED.updated_at, agent_use_id = EXCLUDED.agent_use_id`,
			key, persisted, next, userID, uuid.NullUUID{UUID: sessionID, Valid: sessionID != uuid.Nil}, at, session.AgentUseID()); err != nil {
			return ErrUnavailable
		}
		// A reset records the marker as the value after: the closed audit fact
		// has no room for a flag, and a reader tells a reset from a save by it.
		after := canonical
		if reset {
			after = followsDefaultMarker
		}
		if key == ADEDeviceNameTemplate.Key() {
			if err := secrettarget.PublishAccessChange(ctx, tx); err != nil {
				return err
			}
			if err := prior.CloseNewlyProtectedRenames(ctx, tx, userID, at); err != nil {
				return err
			}
		}
		fact := audit.RuntimeSettingChangeFact{Actor: userID, Session: sessionID, Key: key, Revision: next, At: at}
		if err := recordSettingChange(ctx, tx, session, fact, before, after); err != nil {
			return err
		}
		result = view(definition, &storedRow{value: persisted, revision: next, updatedAt: at, updatedBy: userID})
		return result.readOwnership(ctx, tx)
	})
	if err != nil {
		var owned *codeownership.Conflict
		if errors.As(err, &owned) {
			return SettingView{}, owned
		}
		for _, known := range []error{ErrForbidden, ErrConflict, ErrOutOfOrder} {
			if errors.Is(err, known) {
				return SettingView{}, known
			}
		}
		return SettingView{}, ErrUnavailable
	}
	return result, nil
}

// recordSettingChange keeps the values needed for time-relative policy reads
// and settings history out of agent audit events. The event's retention also
// removes its private values. A browser keeps its existing fact shape.
func recordSettingChange(ctx context.Context, tx pgx.Tx, actor auth.Session, fact audit.RuntimeSettingChangeFact, before, after json.RawMessage) error {
	if actor.AgentGrant != nil {
		return recordDelegatedChange(ctx, tx, actor.AgentGrant.UseID, fact, before, after)
	}
	fact.Before, fact.After = before, after
	entry, err := audit.NewRuntimeSettingChanged(fact)
	if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

// recordDelegatedChange records a change made with a credential's use.
func recordDelegatedChange(ctx context.Context, tx pgx.Tx, use uuid.UUID, fact audit.RuntimeSettingChangeFact, before, after json.RawMessage) error {
	appender := audit.NewPostgresAppender()
	entry, err := audit.NewAgentRuntimeSettingChanged(fact)
	if err != nil || appender.Append(audit.WithAgentUse(ctx, use), tx, entry) != nil {
		return ErrUnavailable
	}
	tag, err := tx.Exec(ctx, `INSERT INTO runtime_setting_agent_change_values(event_id,before_value,after_value)
SELECT d.event_id,$2,$3 FROM api_agent_domain_events d JOIN audit_events e ON e.id=d.event_id
WHERE d.use_event_id=$1 AND e.event_type=$4 AND e.data->>'key'=$5 AND (e.data->>'revision')::bigint=$6`,
		use, before, after, string(audit.RuntimeSettingChanged), fact.Key, fact.Revision)
	if err != nil || tag.RowsAffected() != 1 {
		return ErrUnavailable
	}
	return nil
}

// HistoryLimit is the most changes of one setting a History answers.
const HistoryLimit = 100

// HistoryCapability gates a setting's change history: it is the audit trail, so
// it needs the audit read right, not only the settings right.
const HistoryCapability = authz.AuditRead

// HistoryEntry is one accepted change to a setting, from its audit fact.
// Before is the effective value replaced. After is the value saved, or the
// shipped default for a reset (AfterFollowsDefault true). BeforeFollowsDefault
// says the setting was following the default when this change was made: it is
// the first change, or the one before it was a reset.
type HistoryEntry struct {
	At                   time.Time       `json:"at"`
	ActorUserID          string          `json:"actorUserId"`
	Revision             int64           `json:"revision"`
	Before               json.RawMessage `json:"before"`
	After                json.RawMessage `json:"after"`
	BeforeFollowsDefault bool            `json:"beforeFollowsDefault"`
	AfterFollowsDefault  bool            `json:"afterFollowsDefault"`
}

// SettingHistory is one setting's latest changes, newest first. Truncated says
// older changes exist that it does not list.
type SettingHistory struct {
	Entries   []HistoryEntry
	Truncated bool
}

// History reads the changes of one setting, newest first, under audit.read.
// Runtime settings hold no secret material (the table's own contract), and the
// facts are read only for the registered key asked for.
func (s *Store) History(ctx context.Context, session auth.Session, key string) (SettingHistory, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return SettingHistory{}, ErrUnavailable
	}
	definition, found := s.registry.Lookup(key)
	if !found {
		return SettingHistory{}, ErrUnknownSetting
	}
	var history SettingHistory
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, HistoryCapability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		// One more than is answered: it says whether older changes exist, and
		// it is the change before the oldest one answered.
		rows, err := tx.Query(ctx, `SELECT e.occurred_at, e.actor_user_id::text, (e.data->>'revision')::bigint,
COALESCE(v.before_value, e.data->'before'), COALESCE(v.after_value, e.data->'after')
FROM audit_events e LEFT JOIN runtime_setting_agent_change_values v ON v.event_id=e.id
WHERE e.event_type = $1 AND e.data->>'key' = $2
ORDER BY e.occurred_at DESC, (e.data->>'revision')::bigint DESC LIMIT $3`, string(audit.RuntimeSettingChanged), key, HistoryLimit+1)
		if err != nil {
			return ErrUnavailable
		}
		defer rows.Close()
		entries := []HistoryEntry{}
		for rows.Next() {
			var entry HistoryEntry
			var actor *string
			if err := rows.Scan(&entry.At, &actor, &entry.Revision, &entry.Before, &entry.After); err != nil || len(entry.Before) == 0 || len(entry.After) == 0 {
				return ErrUnavailable
			}
			entry.At = entry.At.UTC()
			if isFollowsDefaultMarker(entry.After) {
				entry.AfterFollowsDefault = true
				entry.After = definition.Default()
			}
			if actor != nil {
				entry.ActorUserID = *actor
			}
			entries = append(entries, entry)
		}
		if rows.Err() != nil {
			return ErrUnavailable
		}
		// Newest first: the entry after one in the list is the change before it.
		for index := range entries {
			if index+1 < len(entries) {
				entries[index].BeforeFollowsDefault = entries[index+1].AfterFollowsDefault
			} else {
				entries[index].BeforeFollowsDefault = entries[index].Revision == 1
			}
		}
		history.Truncated = len(entries) > HistoryLimit
		history.Entries = entries[:min(len(entries), HistoryLimit)]
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrForbidden) {
			return SettingHistory{}, ErrForbidden
		}
		return SettingHistory{}, ErrUnavailable
	}
	return history, nil
}

// The ADE name template supplies the name and the Mac hostname. Its
// scheduled delivery continues independently of the editing session.
func requireNameTemplateAccess(ctx context.Context, tx pgx.Tx, key string, user uuid.UUID) error {
	if key != ADEDeviceNameTemplate.Key() {
		return nil
	}
	restricted, err := secrettarget.NameRestricted(ctx, tx, user.String(), true)
	if err != nil {
		return ErrUnavailable
	}
	if restricted {
		return ErrForbidden
	}
	return nil
}
