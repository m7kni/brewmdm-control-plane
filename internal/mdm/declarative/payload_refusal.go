package declarative

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// PayloadRefusal is the public form of a payload Apple's schema refuses. Cause
// is one of the fixed schema reasons and KeyPath names keys, never a value.
// Identifier is set when the refused payload is already stored, so the caller
// did not choose it: saving a corrected revision of that declaration, or
// unassigning it, repairs it.
type PayloadRefusal struct {
	Cause      string
	KeyPath    string
	Identifier string
}

// OperatorPayloadRefusal returns the payload refusal an operator error carries.
// It is the server's own judgement before anything is stored or sent; what a
// device reports about a delivered declaration is a separate status record.
func OperatorPayloadRefusal(err error) (PayloadRefusal, bool) {
	var refused *schema.PayloadError
	if !errors.Is(err, ErrOperatorInvalidRequest) || !errors.As(err, &refused) {
		return PayloadRefusal{}, false
	}
	result := PayloadRefusal{Cause: refused.Reason, KeyPath: refused.KeyPath}
	var stored *storedPayloadError
	if errors.As(err, &stored) {
		result.Identifier = stored.identifier
	}
	return result, true
}

// storedPayloadError marks a refusal of a declaration that is already stored.
type storedPayloadError struct {
	identifier string
	err        error
}

func (e *storedPayloadError) Error() string { return e.err.Error() }
func (e *storedPayloadError) Unwrap() error { return e.err }

func storedPayloadRefusal(identifier string, err error) error {
	var refused *schema.PayloadError
	if !errors.As(err, &refused) {
		return err
	}
	return &storedPayloadError{identifier: identifier, err: err}
}

// validateRawNumbers checks the original numeric tokens of a payload before it
// is stored or reassigned.
func validateRawNumbers(declarationType string, payload []byte) error {
	if err := schema.ValidateProductivityRawNumbers(declarationType, payload); err != nil {
		return fmt.Errorf("%w: validate raw numbers: %w", errDeclarationValidation, err)
	}
	return nil
}

// validateManagedAppStorePin is a write check, not a manifest filter. Apple
// ignores Version for non-Store sources. Refuse to publish an ignored pin, but
// do not withdraw a previously published configuration or alter its payload.
func validateManagedAppStorePin(declarationType string, payload map[string]any) error {
	if declarationType != managedAppDeclarationType {
		return nil
	}
	install, _ := payload["InstallBehavior"].(map[string]any)
	if _, pinned := install["Version"]; !pinned {
		return nil
	}
	// The ordinary payload validator has already checked that exactly one
	// non-blank source is present and that an assignment, if present, is typed.
	path := "InstallBehavior.Version"
	if payload["AppStoreID"] != nil || payload["BundleID"] != nil {
		license, _ := install["License"].(map[string]any)
		if _, assigned := license["Assignment"]; assigned {
			return nil
		}
		// The Apple Store licence type is required for a pin. This check does
		// not allocate a licence or change the validation of unpinned payloads.
		path = "InstallBehavior.License.Assignment"
	}
	return fmt.Errorf("%w: validate managed app version: %w", errDeclarationValidation, &schema.PayloadError{
		Path: path, KeyPath: path, Reason: schema.PayloadCondition,
	})
}

// StoredPayloadRefusal is one stored declaration, assigned to one enrolment,
// whose payload save validation now refuses. It carries no payload value.
type StoredPayloadRefusal struct {
	DeclarationID uuid.UUID
	EnrolmentID   uuid.UUID
	Identifier    string
	KeyPath       string
	Reason        string
}

// ReportPayloadRefusals lists every stored declaration, per assigned enrolment,
// whose payload Apple's schema or the agent's protection refuses. It only reads: nothing is rewritten,
// unassigned or withdrawn. Saving a corrected revision repairs a listed
// declaration, and unassigning it is always allowed. An assignment whose target
// or payload cannot be read is left to ReportNestedKeyRefusals, which lists it.
func (engine *PostgresEngine) ReportPayloadRefusals(ctx context.Context) ([]StoredPayloadRefusal, error) {
	if engine == nil || engine.pool == nil {
		return nil, errors.New("declarative engine is unavailable")
	}
	var report []StoredPayloadRefusal
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		report = nil
		rows, err := tx.Query(ctx, `SELECT declaration.id, assignment.enrolment_id, declaration.identifier, declaration.declaration_class, declaration.declaration_type, revision.payload
FROM mdm_declarations AS declaration
JOIN mdm_declaration_revisions AS revision ON revision.id = declaration.current_revision_id
JOIN mdm_declaration_assignments AS assignment ON assignment.declaration_id = declaration.id
ORDER BY declaration.identifier, assignment.enrolment_id`)
		if err != nil {
			return err
		}
		type stored struct {
			declarationID, enrolmentID pgtype.UUID
			identifier, class, kind    string
			payload                    []byte
		}
		assigned, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (stored, error) {
			var value stored
			return value, row.Scan(&value.declarationID, &value.enrolmentID, &value.identifier, &value.class, &value.kind, &value.payload)
		})
		if err != nil {
			return err
		}
		targets := map[pgtype.UUID]*schema.Target{}
		for _, row := range assigned {
			target, seen := targets[row.enrolmentID]
			if !seen {
				target, err = readReportTarget(ctx, tx, uuid.UUID(row.enrolmentID.Bytes))
				if err != nil {
					return err
				}
				targets[row.enrolmentID] = target
			}
			payload, decodeErr := decodeDeclarationPayload(row.payload)
			if target == nil || decodeErr != nil {
				continue
			}
			err := schema.ValidateDeclarationPayload(row.kind, payload, *target, serverDerivedKeys(row.class, row.kind)...)
			if err == nil && row.kind == appSettingsType {
				err = validateAppSettings(payload, *target)
			}
			if err == nil {
				err = schema.ValidateProductivityRawNumbers(row.kind, row.payload)
			}
			var refused *schema.PayloadError
			if errors.As(err, &refused) {
				report = append(report, StoredPayloadRefusal{
					DeclarationID: uuid.UUID(row.declarationID.Bytes), EnrolmentID: uuid.UUID(row.enrolmentID.Bytes),
					Identifier: row.identifier, KeyPath: refused.KeyPath, Reason: refused.Reason,
				})
			}
		}
		return nil
	})
	return report, err
}

// readReportTarget returns nil for an enrolment whose target cannot be judged.
// A savepoint keeps one failed read from aborting the whole report.
func readReportTarget(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID) (*schema.Target, error) {
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	target, readErr := validationtarget.Read(ctx, mdmdb.New(savepoint), enrolmentID)
	if readErr != nil {
		return nil, savepoint.Rollback(ctx)
	}
	if err := savepoint.Commit(ctx); err != nil {
		return nil, err
	}
	if schema.ValidateTarget(target) != nil {
		return nil, nil
	}
	return &target, nil
}

// serverDerivedKeys names the top-level keys the server adds to a payload after
// it is validated. A derived asset payload is validated again before storage.
func serverDerivedKeys(declarationClass, declarationType string) []string {
	if declarationClass == "asset" && !InlineAssetType(declarationType) {
		return []string{"Reference"}
	}
	return nil
}
