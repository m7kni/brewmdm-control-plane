// Package customattribute stores authored attribute definitions and separate
// agent-reported and admin-set values. Device group rules consume these facts.
package customattribute

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var (
	ErrInvalidInput = errors.New("custom attribute input is invalid")
	// ErrScriptBodyMark is an ErrInvalidInput that the person can correct: a
	// script starts with a byte order mark, which no signed document may carry.
	ErrScriptBodyMark = fmt.Errorf("%w: a script starts with a byte order mark", ErrInvalidInput)
	ErrForbidden      = errors.New("custom attribute action is forbidden")
	ErrNotFound       = errors.New("custom attribute device was not found")
	ErrUnavailable    = errors.New("custom attribute service is unavailable")
	// ErrRevisionConflict means the published set moved past the revision the
	// caller built its replacement from. Nothing was written.
	ErrRevisionConflict = errors.New("custom attribute definitions changed since the caller's revision")
)

const definitionsRevision = "brewmdm.custom-attribute-definitions/v1"

// futureSkew is how far ahead of the server a device's collection clock may be,
// the bound its other reports keep. A report past it is refused, and one within
// it is recorded as collected now, so no stored collection is in the future.
const futureSkew = time.Duration(protocol.DeviceFactsV1MaximumFutureSkewSeconds) * time.Second

type Definition struct {
	DefinitionID string `json:"definitionId"`
	Name         string `json:"name"`
	ValueType    string `json:"valueType"`
	AdminSet     bool   `json:"adminSet,omitempty"`
	ReadOnly     bool   `json:"readOnly,omitempty"`
	// Script, when set, computes the value on each Mac. Adding, changing or
	// removing it also needs scripts.manage.
	Script *Script `json:"script,omitempty"`
}
type Definitions struct {
	Revision    uint64       `json:"revision"`
	IssuedAt    time.Time    `json:"issuedAt"`
	Definitions []Definition `json:"definitions"`
	// SkippedTargets names the active devices the fleet's scripts do not
	// reach. It is not part of the published set.
	SkippedTargets []targetplatform.Skipped `json:"-"`
}
type Value struct {
	DeviceID     string    `json:"deviceId"`
	DefinitionID string    `json:"definitionId"`
	ValueType    string    `json:"valueType"`
	Value        any       `json:"value"`
	CollectedAt  time.Time `json:"collectedAt"`
	// Source is "agent" for a value the agent collected itself and "script" for
	// one a definition's script computed. Stale marks a retained value that is
	// no longer backed by the latest valid collection from its source.
	Source         string     `json:"source"`
	Stale          bool       `json:"stale"`
	ScriptRevision uint64     `json:"scriptRevision,omitempty"`
	LastAttemptAt  *time.Time `json:"lastAttemptAt,omitempty"`
	LastError      string     `json:"lastError,omitempty"`
}
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

// Create publishes definitions as the whole new set. Publishing replaces the
// set, so it is accepted only while expectedRevision is still the current
// revision: a publish built from an older read, including one delayed in
// transit, is refused with ErrRevisionConflict and writes nothing. The new set
// and its audit event commit together.
func (s *Service) Create(ctx context.Context, session auth.Session, expectedRevision uint64, definitions []Definition) (Definitions, error) {
	if s == nil || s.pool == nil || ctx == nil || expectedRevision > math.MaxInt64 || uint64(len(definitions)) > protocol.CustomAttributesV1MaximumDefinitions {
		return Definitions{}, ErrInvalidInput
	}
	authored, err := validScripts(definitions)
	if err != nil {
		return Definitions{}, err
	}
	protocolDefinitions := make([]protocol.CustomAttributeDefinitionV1, len(definitions))
	adminIDs := []string{}
	adminTypes := []string{}
	for i, definition := range definitions {
		// An admin sets the value of an admin-set definition, so it carries no script.
		if definition.AdminSet && definition.Script != nil {
			return Definitions{}, ErrInvalidInput
		}
		protocolDefinitions[i] = protocol.CustomAttributeDefinitionV1{DefinitionID: definition.DefinitionID, Name: definition.Name, ValueType: definition.ValueType}
		if definition.AdminSet {
			adminIDs = append(adminIDs, definition.DefinitionID)
			adminTypes = append(adminTypes, definition.ValueType)
		}
	}
	var result Definitions
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Fleet-wide publication can overlap a scheduled evaluation, which
		// rechecks the definition revision before publishing its roster. A
		// limited publisher must take the lease before locking authority.
		user, err := canonicalid.Read(session.UserID)
		if err != nil {
			return ErrForbidden
		}
		publishOp := auth.OperationFor("custom-attributes.publish", authz.CustomAttributesManage)
		prePrincipal, err := auth.ResolveActiveUserPrincipal(ctx, tx, user, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		preActor := auth.Actor{Principal: prePrincipal, TokenUse: session.AgentUseID()}
		preQualified, err := auth.QualifyForList(ctx, tx, preActor, publishOp)
		if err != nil {
			return ErrForbidden
		}
		scoped, err := auth.AccessRestricted(ctx, tx, preActor, preQualified)
		if err != nil {
			return ErrUnavailable
		}
		if scoped {
			if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
				return ErrUnavailable
			}
		}
		actor, err := fresh(ctx, tx, session, authz.CustomAttributesManage, s.now().UTC())
		if err != nil {
			return err
		}
		if !scoped {
			// The authority lock now excludes scope assignments. If one
			// arrived since admission, refuse instead of reversing the locks.
			lockedPrincipal, err := auth.ResolveActiveUserPrincipal(ctx, tx, actor, auth.LockNone)
			if err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return ErrUnavailable
			}
			lockedActor := auth.Actor{Principal: lockedPrincipal, TokenUse: session.AgentUseID()}
			lockedQualified, err := auth.QualifyForList(ctx, tx, lockedActor, publishOp)
			if err != nil {
				return ErrForbidden
			}
			scoped, err = auth.AccessRestricted(ctx, tx, lockedActor, lockedQualified)
			if err != nil {
				return ErrUnavailable
			}
			if scoped {
				return ErrForbidden
			}
		}
		// The revision test and the increment are one statement, so two
		// publishes built from the same revision cannot both succeed: the row
		// lock makes the second one re-test against the first one's result.
		var revision int64
		err = tx.QueryRow(ctx, `UPDATE custom_attribute_state SET current_revision=current_revision+1 WHERE singleton=true AND current_revision=$1 RETURNING current_revision`, int64(expectedRevision)).Scan(&revision) // #nosec G115 -- expectedRevision was checked against MaxInt64 above.
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRevisionConflict
		}
		if err != nil || revision < 1 {
			return ErrUnavailable
		}
		currentScript, err := currentScripts(ctx, tx)
		if err != nil {
			return err
		}
		// A definition that leaves the set takes its script with it: it is no
		// longer in authored, so its script counts as removed.
		scriptChanged := scriptChanges(currentScript, authored, definitions)
		facts, err := secrettarget.AccessFacts(ctx, tx, actor.String())
		if err != nil {
			return ErrUnavailable
		}
		if len(facts) > 0 {
			if err := checkDefinitionChanges(ctx, tx, definitions, scriptChanged, facts); err != nil {
				return err
			}
		}
		if len(scriptChanged) > 0 {
			if err := requireScriptAuthority(ctx, tx, session, s.now().UTC()); err != nil {
				return err
			}
		}
		issuedAt := s.now().UTC().Truncate(time.Second)
		document := protocol.CustomAttributeDefinitionsV1{HashRevision: definitionsRevision, Revision: uint64(revision), IssuedAt: issuedAt.Format(time.RFC3339), Definitions: protocolDefinitions}
		raw, err := encodeDefinitions(document)
		if err != nil {
			return ErrInvalidInput
		}
		id := uuid.New()
		if _, err = tx.Exec(ctx, `INSERT INTO custom_attribute_definition_sets(id,revision,canonical_document,created_by_user_id,created_at,admin_definition_ids) VALUES($1,$2,$3,$4,$5,$6::text[]::uuid[])`, id, revision, raw, actor, issuedAt, adminIDs); err != nil {
			return ErrUnavailable
		}
		// A withdrawn or retyped admin definition must not revive an old value
		// if someone later republishes the same identifier.
		if _, err := tx.Exec(ctx, `DELETE FROM custom_attribute_admin_values AS value WHERE NOT EXISTS (
			SELECT 1 FROM unnest($1::text[],$2::text[]) AS current(id,value_type)
			WHERE current.id::uuid=value.definition_id AND current.value_type=value.value_type)`, adminIDs, adminTypes); err != nil {
			return ErrUnavailable
		}
		if err := publishScripts(ctx, tx, id, issuedAt, currentScript, authored, scriptChanged); err != nil {
			return err
		}
		published, err := currentScripts(ctx, tx)
		if err != nil {
			return err
		}
		entry, err := audit.NewCustomAttributeDefinitionsPublished(actor, id, issuedAt)
		if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return ErrUnavailable
		}
		result = Definitions{Revision: uint64(revision), IssuedAt: issuedAt, Definitions: withScripts(definitions, published)}
		markReadOnly(result.Definitions, facts)
		return nil
	})
	if err != nil {
		return Definitions{}, err
	}
	return result, nil
}

const latestDefinitions = `SELECT canonical_document,admin_definition_ids::text[] FROM custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1`

func (s *Service) Resolve(ctx context.Context, deviceID string) ([]byte, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	_, err := canonicalid.Read(deviceID)
	if err != nil {
		return nil, ErrInvalidInput
	}
	var raw []byte
	var adminIDs []string
	err = s.pool.QueryRow(ctx, latestDefinitions).Scan(&raw, &adminIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return encodeDefinitions(protocol.CustomAttributeDefinitionsV1{HashRevision: definitionsRevision, Revision: 0, IssuedAt: time.Unix(0, 0).UTC().Format(time.RFC3339), Definitions: []protocol.CustomAttributeDefinitionV1{}})
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	document, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
	if err != nil {
		return nil, ErrUnavailable
	}
	if len(adminIDs) == 0 {
		return raw, nil
	}
	document.Definitions = slices.DeleteFunc(document.Definitions, func(d protocol.CustomAttributeDefinitionV1) bool {
		return slices.Contains(adminIDs, d.DefinitionID)
	})
	return encodeDefinitions(document)
}

// Report records validated values as JSON. It intentionally has no policy,
// admission, trust, identifier, path, or command dependency. Device group rules
// read what it stores (internal/groups).
func (s *Service) Report(ctx context.Context, deviceID string, raw []byte) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalidInput
	}
	id, err := canonicalid.Read(deviceID)
	if err != nil {
		return ErrInvalidInput
	}
	document, err := protocol.DecodeCustomAttributeValuesV1(raw)
	if err != nil {
		return ErrInvalidInput
	}
	collectedAt, err := time.Parse(time.RFC3339, document.CollectedAt)
	if err != nil {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		collectedAt := collectedAt.UTC()
		if collectedAt.After(now.Add(futureSkew)) {
			return ErrInvalidInput
		}
		if collectedAt.After(now) {
			collectedAt = now
		}
		if err := lockPublication(ctx, tx); err != nil {
			return err
		}
		var definitions []byte
		var adminIDs []string
		if err := tx.QueryRow(ctx, latestDefinitions).Scan(&definitions, &adminIDs); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				// Nothing is defined, and Resolve told the Mac so.
				if len(document.Values) == 0 {
					return nil
				}
				return ErrInvalidInput
			}
			return ErrUnavailable
		}
		set, err := protocol.DecodeCustomAttributeDefinitionsV1(definitions)
		if err != nil {
			return ErrUnavailable
		}
		known := make(map[string]string, len(set.Definitions))
		for _, definition := range set.Definitions {
			if !slices.Contains(adminIDs, definition.DefinitionID) {
				known[definition.DefinitionID] = definition.ValueType
			}
		}
		// A definition with a script takes its value from the script alone: a
		// value the agent reports for it is dropped, as an agent that has none
		// reports a null for every attribute.
		scripted, err := scriptedDefinitions(ctx, tx)
		if err != nil {
			return err
		}
		for _, value := range document.Values {
			if known[value.DefinitionID] != value.ValueType {
				return ErrInvalidInput
			}
			if scripted[value.DefinitionID] {
				continue
			}
			encoded, err := json.Marshal(value.Value)
			if err != nil {
				return ErrInvalidInput
			}
			if _, err = tx.Exec(ctx, `INSERT INTO custom_attribute_values(device_id,definition_id,value_type,value,collected_at,accepted_at) VALUES($1,$2,$3,$4::jsonb,$5,clock_timestamp()) ON CONFLICT(device_id,definition_id) DO UPDATE SET value_type=EXCLUDED.value_type,value=EXCLUDED.value,collected_at=EXCLUDED.collected_at,accepted_at=EXCLUDED.accepted_at,source='agent',stale=false,script_revision=NULL,last_attempt_at=NULL,last_error=NULL`, id, value.DefinitionID, value.ValueType, encoded, collectedAt); err != nil {
				return ErrUnavailable
			}
		}
		// Recorded for an empty report too: a value this report omits is stale.
		// A stored collection later than its acceptance predates the bound above;
		// keeping it would make every later report look old.
		if _, err := tx.Exec(ctx, `INSERT INTO custom_attribute_reports(device_id,collected_at,accepted_at) VALUES($1,$2,clock_timestamp()) ON CONFLICT(device_id) DO UPDATE SET collected_at=CASE WHEN custom_attribute_reports.collected_at>custom_attribute_reports.accepted_at THEN EXCLUDED.collected_at ELSE GREATEST(custom_attribute_reports.collected_at,EXCLUDED.collected_at) END,accepted_at=EXCLUDED.accepted_at`, id, collectedAt); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}

func (s *Service) List(ctx context.Context, session auth.Session) (Definitions, []Value, error) {
	return s.list(ctx, session, nil)
}

// ListDevice returns one endpoint's observations and definition metadata, never script bodies.
// It requires the same fleet-wide read authority as List.
func (s *Service) ListDevice(ctx context.Context, session auth.Session, deviceID string) (Definitions, []Value, error) {
	id, err := canonicalid.Read(deviceID)
	if err != nil {
		return Definitions{}, nil, ErrInvalidInput
	}
	return s.list(ctx, session, &id)
}

func (s *Service) list(ctx context.Context, session auth.Session, deviceID *uuid.UUID) (Definitions, []Value, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return Definitions{}, nil, ErrInvalidInput
	}
	if deviceID != nil {
		var result Definitions
		var values []Value
		err := store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			now := s.now().UTC()
			if _, err := current(ctx, tx, session, authz.CustomAttributesRead, now); err != nil {
				return err
			}
			actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.CustomAttributesRead, auth.LockNone)
			if err != nil {
				if errors.Is(err, auth.ErrSessionUnavailable) {
					return ErrForbidden
				}
				return ErrUnavailable
			}
			decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("custom-attributes.device.read", authz.CustomAttributesRead),
				devicescope.Target{Kind: devicescope.TargetEndpoint, ID: *deviceID})
			if err != nil {
				return ErrUnavailable
			}
			if decision.Result == auth.Invisible {
				return ErrNotFound
			}
			if decision.Result != auth.Permit {
				return ErrForbidden
			}
			var listErr error
			result, values, listErr = s.readList(ctx, tx, session, deviceID)
			return listErr
		})
		if err != nil {
			return Definitions{}, nil, err
		}
		return result, values, nil
	}
	if err := s.authorize(ctx, session, authz.CustomAttributesRead); err != nil {
		return Definitions{}, nil, err
	}
	return s.readList(ctx, s.pool, session, nil)
}

type customAttributeQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (s *Service) readList(ctx context.Context, q customAttributeQuerier, session auth.Session, deviceID *uuid.UUID) (Definitions, []Value, error) {
	facts, err := secrettarget.AccessFacts(ctx, q, session.UserID)
	if err != nil {
		return Definitions{}, nil, ErrUnavailable
	}
	var result Definitions
	var raw []byte
	var adminIDs []string
	if err := q.QueryRow(ctx, latestDefinitions).Scan(&raw, &adminIDs); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Definitions{}, nil, ErrUnavailable
	}
	if len(raw) != 0 {
		document, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
		if err != nil {
			return Definitions{}, nil, ErrUnavailable
		}
		issuedAt, err := time.Parse(time.RFC3339, document.IssuedAt)
		if err != nil {
			return Definitions{}, nil, ErrUnavailable
		}
		result = Definitions{Revision: document.Revision, IssuedAt: issuedAt.UTC()}
		for _, d := range document.Definitions {
			result.Definitions = append(result.Definitions, Definition{DefinitionID: d.DefinitionID, Name: d.Name, ValueType: d.ValueType, AdminSet: slices.Contains(adminIDs, d.DefinitionID)})
		}
		if deviceID == nil {
			scripts, err := currentScripts(ctx, s.pool)
			if err != nil {
				return Definitions{}, nil, err
			}
			result.Definitions = withScripts(result.Definitions, scripts)
			if slices.ContainsFunc(result.Definitions, func(d Definition) bool { return d.Script != nil }) {
				if result.SkippedTargets, err = s.skippedByScripts(ctx); err != nil {
					return Definitions{}, nil, ErrUnavailable
				}
			}
		}
	}
	markReadOnly(result.Definitions, facts)
	// Keep historical agent values visible, but a newer report that omits a
	// value does not confirm it. Stored script observations keep their own
	// freshness; they do not depend on the standalone agent report.
	rows, err := q.Query(ctx, `SELECT v.device_id,v.definition_id,v.value_type,v.value,v.collected_at,v.source,
		v.stale OR (v.source='agent' AND (COALESCE(latest.active OR date_trunc('second',v.collected_at)<=latest.created_at,false)
			OR r.collected_at IS DISTINCT FROM v.collected_at OR v.collected_at>v.accepted_at OR r.collected_at>r.accepted_at)),
		COALESCE(v.script_revision,0),v.last_attempt_at,COALESCE(v.last_error,'')
		FROM custom_attribute_values v LEFT JOIN custom_attribute_reports r ON r.device_id=v.device_id
		LEFT JOIN (SELECT DISTINCT ON (definition_id) definition_id,body IS NOT NULL AS active,created_at
			FROM custom_attribute_scripts ORDER BY definition_id,revision DESC) latest USING (definition_id)
		WHERE NOT (v.definition_id=ANY($1::text[]::uuid[]))
		AND ($2::uuid IS NULL OR v.device_id=$2)
		ORDER BY v.device_id,v.definition_id`, append([]string{}, adminIDs...), deviceID)
	if err != nil {
		return Definitions{}, nil, ErrUnavailable
	}
	defer rows.Close()
	values := []Value{}
	for rows.Next() {
		var id uuid.UUID
		var value json.RawMessage
		var item Value
		var revision int64
		if err := rows.Scan(&id, &item.DefinitionID, &item.ValueType, &value, &item.CollectedAt, &item.Source, &item.Stale, &revision, &item.LastAttemptAt, &item.LastError); err != nil || json.Unmarshal(value, &item.Value) != nil || revision < 0 {
			return Definitions{}, nil, ErrUnavailable
		}
		item.DeviceID = id.String()
		item.CollectedAt = item.CollectedAt.UTC()
		item.ScriptRevision = uint64(revision) // #nosec G115 -- checked non-negative above.
		if item.LastAttemptAt != nil {
			attempt := item.LastAttemptAt.UTC()
			item.LastAttemptAt = &attempt
		}
		values = append(values, item)
	}
	if rows.Err() != nil {
		return Definitions{}, nil, ErrUnavailable
	}
	return result, values, nil
}

func (s *Service) skippedByScripts(ctx context.Context) (skipped []targetplatform.Skipped, err error) {
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		skipped, err = targetplatform.SkippedActive(ctx, tx)
		return err
	})
	return skipped, err
}

func markReadOnly(definitions []Definition, facts map[string]bool) {
	for i, d := range definitions {
		definitions[i].ReadOnly = facts[secrettarget.CustomAttributeFactPrefix+d.DefinitionID]
	}
}

// A publication replaces the set. Compare both sides under the revision
// lock so withdrawal, restoration and source changes count as edits.
func checkDefinitionChanges(ctx context.Context, tx pgx.Tx, next []Definition, scriptChanged []string, facts map[string]bool) error {
	protected := func(id string) bool { return facts[secrettarget.CustomAttributeFactPrefix+id] }
	if slices.ContainsFunc(scriptChanged, protected) {
		return ErrForbidden
	}
	var raw []byte
	var admins []string
	err := tx.QueryRow(ctx, latestDefinitions).Scan(&raw, &admins)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ErrUnavailable
	}
	prior := map[string]Definition{}
	if len(raw) > 0 {
		doc, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
		if err != nil {
			return ErrUnavailable
		}
		for _, d := range doc.Definitions {
			if protected(d.DefinitionID) {
				prior[d.DefinitionID] = Definition{Name: d.Name, ValueType: d.ValueType, AdminSet: slices.Contains(admins, d.DefinitionID)}
			}
		}
	}
	for _, d := range next {
		if !protected(d.DefinitionID) {
			continue
		}
		old, ok := prior[d.DefinitionID]
		if !ok || old.Name != d.Name || old.ValueType != d.ValueType || old.AdminSet != d.AdminSet {
			return ErrForbidden
		}
		delete(prior, d.DefinitionID)
	}
	if len(prior) > 0 {
		return ErrForbidden
	}
	return nil
}

func (s *Service) authorize(ctx context.Context, session auth.Session, capability authz.Capability) error {
	return store.WithTx(ctx, s.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error { _, err := current(ctx, tx, session, capability, s.now().UTC()); return err })
}
func current(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, now time.Time) (uuid.UUID, error) {
	if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, capability); err != nil {
		return uuid.Nil, ErrForbidden
	}
	return canonicalid.Read(session.UserID)
}
func fresh(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability, now time.Time) (uuid.UUID, error) {
	if session.AgentGrant != nil {
		user, err := canonicalid.Read(session.UserID)
		if err != nil || auth.RequireAgentGrant(ctx, tx, session, capability, true) != nil {
			return uuid.Nil, ErrForbidden
		}
		return user, nil
	}
	user, e := canonicalid.Read(session.UserID)
	sid, se := canonicalid.Read(session.ID)
	if e != nil || se != nil || session.Scope != authz.GeneralSession {
		return uuid.Nil, ErrForbidden
	}
	if auth.RequireRoutineSessionCapability(ctx, tx, user, sid, now, capability) != nil {
		return uuid.Nil, ErrForbidden
	}
	return user, nil
}

func encodeDefinitions(value protocol.CustomAttributeDefinitionsV1) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	_, err = protocol.DecodeCustomAttributeDefinitionsV1(raw)
	return raw, err
}
