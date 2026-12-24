package declarative

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// NestedKeyRefusal is one payload key, array element or choice the pinned Apple
// schema does not support on the target. KeyPath is the payload's own key path,
// with array positions in brackets (for example Beta.OfferPrograms[0].Token).
type NestedKeyRefusal struct {
	KeyPath string
	Reason  string
	// cause is the typed schema refusal behind Reason, when there is one.
	cause error
}

// StoredNestedKeyRefusal is one stored declaration, assigned to one enrolment,
// that save validation would now refuse. It is reported, never rewritten.
type StoredNestedKeyRefusal struct {
	DeclarationID   uuid.UUID
	EnrolmentID     uuid.UUID
	Identifier      string
	DeclarationType string
	NestedKeyRefusal
}

// Reasons a stored declaration could not be checked. They are fixed strings, so
// a report never carries a database error or any payload content.
const (
	UnreadableTarget  = "validation target is unreadable"
	UnreadablePayload = "stored payload is not a JSON object"
)

// UnreadableStoredDeclaration is one assigned stored declaration the report
// could not check, with the fixed reason.
type UnreadableStoredDeclaration struct {
	DeclarationID uuid.UUID
	EnrolmentID   uuid.UUID
	Identifier    string
	Reason        string
}

// NestedKeyReport is the read-only result of ReportNestedKeyRefusals.
type NestedKeyReport struct {
	Refusals   []StoredNestedKeyRefusal
	Unreadable []UnreadableStoredDeclaration
}

// nestedKeyIndex is the generated builder catalogue, indexed for a walk of one
// declaration payload: the children of every generated path, per type.
type nestedKeyIndex map[string]map[string]*nestedKeys

// nestedKeys holds the children of one generated path: its keys by wire name,
// the ANY key of a free-form dictionary, and the element of an array.
type nestedKeys struct {
	known    map[string]*schema.BuilderField
	wildcard *schema.BuilderField
	element  *schema.BuilderField
}

// indexNestedKeys keys the child fields of every generated path of one type.
func indexNestedKeys(children map[string][]schema.BuilderField) map[string]*nestedKeys {
	index := make(map[string]*nestedKeys, len(children))
	for path, fields := range children {
		keys := &nestedKeys{known: make(map[string]*schema.BuilderField, len(fields))}
		for position := range fields {
			field := &fields[position]
			switch {
			case field.ArrayItem:
				if keys.element == nil {
					keys.element = field
				}
			case field.WireKey == "ANY":
				keys.wildcard = field
			default:
				keys.known[field.WireKey] = field
			}
		}
		index[path] = keys
	}
	return index
}

var loadNestedKeyIndex = sync.OnceValues(func() (nestedKeyIndex, error) {
	catalogue, err := schema.LoadBuilderCatalogue()
	if err != nil {
		return nil, err
	}
	index := nestedKeyIndex{}
	for _, summary := range catalogue.Types {
		if summary.Family != schema.BuilderFamilyDeclaration {
			continue
		}
		descriptor, found, err := schema.LookupBuilderDescriptor(schema.BuilderFamilyDeclaration, summary.Schema)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, schema.ErrBuilderCatalogueInvalid
		}
		children := map[string][]schema.BuilderField{}
		for _, field := range descriptor.Type.Fields {
			parent := ""
			if field.Path != field.WireKey {
				parent = strings.TrimSuffix(field.Path, "."+field.WireKey)
			}
			children[parent] = append(children[parent], field)
		}
		index[summary.PayloadType] = indexNestedKeys(children)
	}
	return index, nil
})

// NestedKeyRefusals walks the nested keys of one declaration payload through
// the generated builder metadata and returns every key, array element and
// choice whose generated support rules refuse the complete target: platform,
// version, channel, enrolment, scope, supervision, ADE and Shared iPad.
// Top-level keys are judged by schema.ValidateKey in validateSave, so they are
// not repeated here; their choices are judged here. A key the metadata does not
// describe, and a value whose shape differs from the generated type, are left
// to the other validators. Nothing refused is descended into.
func NestedKeyRefusals(declarationType string, payload map[string]any, target schema.Target) ([]NestedKeyRefusal, error) {
	return walkDeclaration(declarationType, payload, nestedKeyWalk{target: target, closed: closedDeclarationType(declarationType)})
}

// payloadSupported reports whether Apple's support rules admit every key,
// array element and choice of one stored payload on the target. It judges only
// those rules, top-level keys included: what save refuses for another reason
// (a malformed value, a credential outside its asset) is the author's to
// repair and does not withdraw a delivered declaration.
func payloadSupported(declarationType string, payload map[string]any, target schema.Target) (bool, error) {
	// Stored declarations may contain withdrawn beta keys that the public
	// builder no longer describes. Check their closed shapes on delivery.
	switch declarationType {
	case "com.apple.configuration.siri.settings", "com.apple.configuration.battery.settings":
		return schema.ValidateDeclarationPayload(declarationType, payload, target) == nil, nil
	case extensibleSSOType:
		if validatePlatformSSORequirements(payload, target) != nil {
			return false, nil
		}
	}
	if declarationType == statusSubscriptionType && schema.Validate(schema.FamilyStatusItem, schema.BatteryShipModeStatus, target) != nil {
		items, _ := payload["StatusItems"].([]any)
		for _, item := range items {
			entry, _ := item.(map[string]any)
			if entry["Name"] == schema.BatteryShipModeStatus {
				return false, nil
			}
		}
	}
	refusals, err := walkDeclaration(declarationType, payload, nestedKeyWalk{target: target, topLevel: true})
	return err == nil && len(refusals) == 0, err
}

func walkDeclaration(declarationType string, payload map[string]any, walk nestedKeyWalk) ([]NestedKeyRefusal, error) {
	if err := schema.ValidateTarget(walk.target); err != nil {
		return nil, err
	}
	index, err := loadNestedKeyIndex()
	if err != nil {
		return nil, err
	}
	children, ok := index[declarationType]
	if !ok {
		return nil, nil
	}
	walk.declarationType, walk.children = declarationType, children
	walk.object("", "", payload)
	return walk.refusals, nil
}

// nestedKeyWalk visits every described value of one declaration payload.
// anyPlatform skips the support checks (a walk that only collects); topLevel
// also judges top-level keys; closed refuses what a closed declaration type may
// not carry (see closedDeclarationTypes); visit, when set, sees every described
// value before it is descended into.
type nestedKeyWalk struct {
	declarationType string
	children        map[string]*nestedKeys
	target          schema.Target
	anyPlatform     bool
	topLevel        bool
	closed          bool
	visit           func(field schema.BuilderField, keyPath string, raw any)
	refusals        []NestedKeyRefusal
}

// supported records a refusal and returns false when the support list refuses
// the walk's target. A list with no entry for the platform is refused, as the
// raw-profile validator refuses it.
func (walk *nestedKeyWalk) supported(support []schema.BuilderSupport, keyPath string) bool {
	if walk.anyPlatform {
		return true
	}
	if err := schema.ValidateSupport("the key", support, walk.target); err != nil {
		walk.refusals = append(walk.refusals, NestedKeyRefusal{KeyPath: keyPath, Reason: err.Error(), cause: err})
		return false
	}
	return true
}

func (walk *nestedKeyWalk) object(generatedPath, keyPath string, values map[string]any) {
	described := walk.children[generatedPath]
	if described == nil {
		described = &nestedKeys{}
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		path := key
		if keyPath != "" {
			path = keyPath + "." + key
		}
		field, ok := described.known[key]
		if !ok {
			if described.wildcard == nil {
				// Top-level keys are schema.ValidateKey's to judge.
				if walk.closed && keyPath != "" {
					walk.refusals = append(walk.refusals, NestedKeyRefusal{KeyPath: path, Reason: undescribedKeyReason})
				}
				continue
			}
			field = described.wildcard
			if walk.closed && auditexport.SensitiveMember(key, auditexport.ValueKind(values[key])) && !protectedReferenceAt(walk.declarationType, keyPath, values[key]) {
				walk.refusals = append(walk.refusals, NestedKeyRefusal{KeyPath: path, Reason: credentialKeyReason})
				continue
			}
		}
		if (keyPath != "" || walk.topLevel) && !walk.supported(field.Support, path) {
			continue
		}
		walk.value(*field, path, values[key])
	}
}

func (walk *nestedKeyWalk) value(field schema.BuilderField, keyPath string, raw any) {
	if walk.visit != nil {
		walk.visit(field, keyPath, raw)
	}
	if walk.closed {
		// A value of another JSON type than the described one is never passed
		// on: a dictionary under a string key would otherwise go unread.
		if !describedKind(field.ValueType, raw) {
			walk.refusals = append(walk.refusals, NestedKeyRefusal{KeyPath: keyPath, Reason: undescribedValueReason})
			return
		}
		if text, ok := raw.(string); ok {
			if reason := endpointRefusal(field, text); reason != "" {
				walk.refusals = append(walk.refusals, NestedKeyRefusal{KeyPath: keyPath, Reason: reason})
				return
			}
		}
	}
	if !walk.anyPlatform {
		if err := walk.choice(field, raw); err != nil {
			walk.refusals = append(walk.refusals, NestedKeyRefusal{KeyPath: keyPath, Reason: err.Error(), cause: err})
			return
		}
	}
	switch field.ValueType {
	case "any":
		if walk.closed {
			walk.freeForm(keyPath, raw)
		}
	case "dictionary":
		if values, ok := raw.(map[string]any); ok {
			walk.object(field.Path, keyPath, values)
		}
	case "array":
		entries, ok := raw.([]any)
		if !ok {
			return
		}
		described := walk.children[field.Path]
		if described == nil || described.element == nil {
			return
		}
		for position, entry := range entries {
			path := keyPath + "[" + strconv.Itoa(position) + "]"
			if walk.supported(described.element.Support, path) {
				walk.value(*described.element, path, entry)
			}
		}
	}
}

// choice judges a value of a key with a closed list of choices. A value of
// another shape is left to the other validators.
func (walk *nestedKeyWalk) choice(field schema.BuilderField, raw any) error {
	switch value := raw.(type) {
	case string:
		return schema.ValidateDeclarationChoice(walk.declarationType, field, value, walk.target)
	case float64:
		return schema.ValidateDeclarationChoice(walk.declarationType, field, strconv.FormatFloat(value, 'f', -1, 64), walk.target)
	}
	return nil
}

// freeForm refuses a secret-named key anywhere inside a value Apple leaves
// free-form (an ANY member), using the one key-name masking rule.
func (walk *nestedKeyWalk) freeForm(keyPath string, raw any) {
	switch typed := raw.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			path := keyPath + "." + key
			if auditexport.SensitiveMember(key, auditexport.ValueKind(typed[key])) && !protectedReferenceAt(walk.declarationType, keyPath, typed[key]) {
				walk.refusals = append(walk.refusals, NestedKeyRefusal{KeyPath: path, Reason: credentialKeyReason})
				continue
			}
			walk.freeForm(path, typed[key])
		}
	case []any:
		for position, entry := range typed {
			walk.freeForm(keyPath+"["+strconv.Itoa(position)+"]", entry)
		}
	}
}

// nestedKeyError names every refused key path and keeps the typed schema
// refusals matchable, so a supervision refusal of a nested key is classified
// like one of a top-level key.
type nestedKeyError struct {
	text   string
	causes []error
}

func (e *nestedKeyError) Error() string   { return e.text }
func (e *nestedKeyError) Unwrap() []error { return e.causes }

func validateNestedKeySupport(declarationType string, payload map[string]any, target schema.Target) error {
	refusals, err := NestedKeyRefusals(declarationType, payload, target)
	if err != nil {
		return err
	}
	if len(refusals) == 0 {
		return nil
	}
	parts := make([]string, 0, len(refusals))
	var causes []error
	for _, refusal := range refusals {
		parts = append(parts, fmt.Sprintf("%q: %s", refusal.KeyPath, refusal.Reason))
		if refusal.cause != nil {
			causes = append(causes, refusal.cause)
		}
	}
	return &nestedKeyError{text: fmt.Sprintf("declaration key path unsupported on %s: %s", target.OS, strings.Join(parts, "; ")), causes: causes}
}

// ReportNestedKeyRefusals lists every stored declaration, per assigned
// enrolment, that save validation now refuses for an unsupported nested key.
// It only reads: nothing is rewritten or unassigned. The manifest withholds the
// support refusals on its own, from the same rules (EligibleManifestRows).
// An enrolment whose validation target cannot be read, or a stored payload that
// cannot be decoded, is listed as unreadable and does not hide other findings.
func (engine *PostgresEngine) ReportNestedKeyRefusals(ctx context.Context) (NestedKeyReport, error) {
	if engine == nil || engine.pool == nil {
		return NestedKeyReport{}, errors.New("declarative engine is unavailable")
	}
	var report NestedKeyReport
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		report = NestedKeyReport{}
		rows, err := tx.Query(ctx, `SELECT assignment.enrolment_id, declaration.id, declaration.identifier, declaration.declaration_type, revision.payload
FROM mdm_declaration_assignments AS assignment
JOIN mdm_declarations AS declaration ON declaration.id = assignment.declaration_id
JOIN mdm_declaration_revisions AS revision ON revision.id = declaration.current_revision_id
ORDER BY declaration.identifier, assignment.enrolment_id`)
		if err != nil {
			return err
		}
		type stored struct {
			enrolmentID, declarationID pgtype.UUID
			identifier, kind           string
			payload                    []byte
		}
		var assigned []stored
		for rows.Next() {
			var row stored
			if err := rows.Scan(&row.enrolmentID, &row.declarationID, &row.identifier, &row.kind, &row.payload); err != nil {
				rows.Close()
				return err
			}
			assigned = append(assigned, row)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		type readTarget struct {
			target schema.Target
			ok     bool
		}
		targets := map[pgtype.UUID]readTarget{}
		for _, row := range assigned {
			unreadable := func(reason string) {
				report.Unreadable = append(report.Unreadable, UnreadableStoredDeclaration{
					DeclarationID: uuid.UUID(row.declarationID.Bytes), EnrolmentID: uuid.UUID(row.enrolmentID.Bytes),
					Identifier: row.identifier, Reason: reason,
				})
			}
			read, seen := targets[row.enrolmentID]
			if !seen {
				read = readTarget{}
				// A savepoint keeps one failed read from aborting the whole report.
				savepoint, err := tx.Begin(ctx)
				if err != nil {
					return err
				}
				target, readErr := validationtarget.Read(ctx, mdmdb.New(engine.pool).WithTx(savepoint), uuid.UUID(row.enrolmentID.Bytes))
				if readErr == nil && schema.ValidateTarget(target) == nil {
					read = readTarget{target: target, ok: true}
				}
				if readErr != nil {
					if err := savepoint.Rollback(ctx); err != nil {
						return err
					}
				} else if err := savepoint.Commit(ctx); err != nil {
					return err
				}
				targets[row.enrolmentID] = read
			}
			if !read.ok {
				unreadable(UnreadableTarget)
				continue
			}
			payload, err := decodeDeclarationPayload(row.payload)
			if err != nil {
				unreadable(UnreadablePayload)
				continue
			}
			refusals, err := NestedKeyRefusals(row.kind, payload, read.target)
			if err != nil {
				return err
			}
			for _, refusal := range refusals {
				report.Refusals = append(report.Refusals, StoredNestedKeyRefusal{
					DeclarationID: uuid.UUID(row.declarationID.Bytes), EnrolmentID: uuid.UUID(row.enrolmentID.Bytes),
					Identifier: row.identifier, DeclarationType: row.kind, NestedKeyRefusal: refusal,
				})
			}
		}
		return nil
	})
	if err != nil {
		return NestedKeyReport{}, err
	}
	return report, nil
}
