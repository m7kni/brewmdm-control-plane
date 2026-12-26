package customattribute

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicesubject"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// AdminValueChange sets one device's authored value. A JSON null clears it.
// Enrolment IDs refer to MDM-only device channels, never to a user channel
// or an enrolment that a correlated endpoint already represents.
type AdminValueChange struct {
	SubjectKind  string          `json:"subjectKind"`
	DeviceID     string          `json:"deviceId"`
	DefinitionID string          `json:"definitionId"`
	Value        json.RawMessage `json:"value"`
}

type adminWrite struct {
	kind               string
	device, definition uuid.UUID
	value              json.RawMessage
	csvSet             *string
}

func parseAdminTarget(kind, deviceID, definitionID string) (adminWrite, error) {
	device, deviceErr := canonicalid.Read(deviceID)
	definition, definitionErr := canonicalid.Read(definitionID)
	if (kind != "endpoint" && kind != "enrolment") || deviceErr != nil || definitionErr != nil {
		return adminWrite{}, ErrInvalidInput
	}
	return adminWrite{kind: kind, device: device, definition: definition}, nil
}

// SetAdminValue changes an admin-set attribute and records a value-free audit
// event in the same transaction. It does not modify any endpoint report.
func (s *Service) SetAdminValue(ctx context.Context, session auth.Session, change AdminValueChange) error {
	write, err := parseAdminTarget(change.SubjectKind, change.DeviceID, change.DefinitionID)
	write.value = bytes.TrimSpace(change.Value)
	if err != nil || len(write.value) == 0 {
		return ErrInvalidInput
	}
	return s.writeAdminValues(ctx, session, []adminWrite{write})
}

// ImportAdminValues applies a CSV of exact device and definition IDs atomically.
// The operation column distinguishes clearing from setting an empty string.
func (s *Service) ImportAdminValues(ctx context.Context, session auth.Session, document string) error {
	if uint64(len(document)) > protocol.CustomAttributesV1OuterIngressBytes {
		return ErrInvalidInput
	}
	reader := csv.NewReader(strings.NewReader(document))
	header, err := reader.Read()
	if err != nil || !slices.Equal(header, []string{"subjectKind", "deviceId", "definitionId", "operation", "value"}) {
		return ErrInvalidInput
	}
	type key struct {
		kind               string
		device, definition uuid.UUID
	}
	seen := map[key]bool{}
	var writes []adminWrite
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || uint64(len(writes)) >= protocol.CustomAttributesV1MaximumValues {
			return ErrInvalidInput
		}
		write, err := parseAdminTarget(row[0], row[1], row[2])
		if err != nil {
			return err
		}
		k := key{write.kind, write.device, write.definition}
		if seen[k] {
			return ErrInvalidInput
		}
		seen[k] = true
		switch {
		case row[3] == "set":
			write.csvSet = &row[4]
		case row[3] == "clear" && row[4] == "":
			write.value = json.RawMessage("null")
		default:
			return ErrInvalidInput
		}
		writes = append(writes, write)
	}
	if len(writes) == 0 {
		return ErrInvalidInput
	}
	// Acquiring row locks in the same order also covers overlapping imports.
	slices.SortFunc(writes, func(a, b adminWrite) int {
		if c := strings.Compare(a.kind, b.kind); c != 0 {
			return c
		}
		if c := bytes.Compare(a.device[:], b.device[:]); c != 0 {
			return c
		}
		return bytes.Compare(a.definition[:], b.definition[:])
	})
	return s.writeAdminValues(ctx, session, writes)
}

func (s *Service) writeAdminValues(ctx context.Context, session auth.Session, writes []adminWrite) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		nowAuth := s.now().UTC()
		actor, err := fresh(ctx, tx, session, authz.CustomAttributesManage, nowAuth)
		if err != nil {
			return err
		}
		resolvedActor, err := auth.ResolveActorForSession(ctx, tx, session, nowAuth, authz.CustomAttributesManage, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		targets := make([]devicescope.Target, len(writes))
		for i, write := range writes {
			kind := devicescope.TargetEndpoint
			if write.kind == "enrolment" {
				kind = devicescope.TargetEnrolment
			}
			targets[i] = devicescope.Target{Kind: kind, ID: write.device}
		}
		decision, err := auth.Decide(ctx, tx, resolvedActor, auth.OperationFor("custom-attributes.values.write", authz.CustomAttributesManage), targets...)
		if err != nil {
			return ErrUnavailable
		}
		if decision.Result != auth.Permit {
			return ErrForbidden
		}
		facts, err := secrettarget.AccessFacts(ctx, tx, actor.String())
		if err != nil {
			return ErrUnavailable
		}
		for _, write := range writes {
			if facts[secrettarget.CustomAttributeFactPrefix+write.definition.String()] {
				return ErrForbidden
			}
		}
		origin, err := originOf(session)
		if err != nil {
			return err
		}
		// Keep each batch on one definition revision, including source and type.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM custom_attribute_state WHERE singleton FOR SHARE`); err != nil {
			return ErrUnavailable
		}
		types, err := adminValueTypes(ctx, tx)
		if err != nil {
			return err
		}
		for i := range writes {
			write := &writes[i]
			id := write.definition.String()
			valueType, ok := types[id]
			if !ok {
				return ErrInvalidInput
			}
			if write.csvSet != nil {
				if valueType == "integer" || valueType == "boolean" {
					write.value = json.RawMessage(*write.csvSet)
					if bytes.Equal(bytes.TrimSpace(write.value), []byte("null")) {
						return ErrInvalidInput
					}
				} else if write.value, err = json.Marshal(*write.csvSet); err != nil {
					return ErrInvalidInput
				}
			}
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		for _, write := range writes {
			if err := write.apply(ctx, tx, actor, origin, types[write.definition.String()], now); err != nil {
				return err
			}
		}
		// A credential use holds one resource: the first device in write order.
		// Each change's audit event names its own device under the same use.
		if err := auth.RecordAgentResource(ctx, tx, writes[0].device.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}

// writeOrigin is how the actor acted: a browser session or an agent credential.
type writeOrigin struct{ session, agentCredential uuid.UUID }

// originOf runs after fresh has admitted the session or grant.
func originOf(session auth.Session) (writeOrigin, error) {
	if session.AgentGrant != nil {
		return writeOrigin{agentCredential: session.AgentGrant.TokenID}, nil
	}
	id, err := canonicalid.Read(session.ID)
	if err != nil {
		return writeOrigin{}, ErrForbidden
	}
	return writeOrigin{session: id}, nil
}

func (write adminWrite) apply(ctx context.Context, tx pgx.Tx, actor uuid.UUID, origin writeOrigin, valueType string, now time.Time) error {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT CASE WHEN $1='endpoint' THEN EXISTS (
		SELECT 1 FROM managed_endpoints WHERE id=$2 AND status='active') ELSE EXISTS (
		SELECT 1 FROM mdm_enrolments AS enrolment WHERE enrolment.id=$2 AND `+devicesubject.AgentlessEligibility+`) END`, write.kind, write.device).Scan(&exists); err != nil {
		return ErrUnavailable
	}
	cleared := string(write.value) == "null"
	if !exists || (!cleared && !validAdminValue(write, valueType, now)) {
		return ErrInvalidInput
	}
	if cleared {
		if _, err := tx.Exec(ctx, `DELETE FROM custom_attribute_admin_values WHERE subject_kind=$1 AND subject_id=$2 AND definition_id=$3`, write.kind, write.device, write.definition); err != nil {
			return ErrUnavailable
		}
	} else if _, err := tx.Exec(ctx, `INSERT INTO custom_attribute_admin_values(subject_kind,subject_id,definition_id,endpoint_id,enrolment_id,value_type,value,updated_at)
		VALUES ($1,$2,$3,CASE WHEN $1='endpoint' THEN $2::uuid END,CASE WHEN $1='enrolment' THEN $2::uuid END,$4,$5::jsonb,$6)
		ON CONFLICT(subject_kind,subject_id,definition_id) DO UPDATE SET value=EXCLUDED.value,value_type=EXCLUDED.value_type,updated_at=EXCLUDED.updated_at`, write.kind, write.device, write.definition, valueType, write.value, now); err != nil {
		return ErrUnavailable
	}
	entry, err := audit.NewCustomAttributeValueChanged(actor, origin.session, origin.agentCredential, write.device, write.definition, write.kind, cleared, now)
	if err != nil || audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

func adminValueTypes(ctx context.Context, tx pgx.Tx) (map[string]string, error) {
	var raw []byte
	var adminIDs []string
	err := tx.QueryRow(ctx, latestDefinitions).Scan(&raw, &adminIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidInput
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	set, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
	if err != nil {
		return nil, ErrUnavailable
	}
	types := make(map[string]string, len(adminIDs))
	for _, definition := range set.Definitions {
		if slices.Contains(adminIDs, definition.DefinitionID) {
			types[definition.DefinitionID] = definition.ValueType
		}
	}
	return types, nil
}

func validAdminValue(write adminWrite, valueType string, at time.Time) bool {
	// Use the same typed values and bounds as the existing custom attribute
	// vocabulary without exposing this value to the agent.
	raw, err := json.Marshal(protocol.CustomAttributeValuesV1{
		HashRevision: "brewmdm.custom-attribute-values/v1",
		CollectedAt:  at.UTC().Format(time.RFC3339),
		Values:       []protocol.CustomAttributeValueV1{{DefinitionID: write.definition.String(), ValueType: valueType, Value: write.value}},
	})
	if err != nil {
		return false
	}
	_, err = protocol.DecodeCustomAttributeValuesV1(raw)
	return err == nil
}
