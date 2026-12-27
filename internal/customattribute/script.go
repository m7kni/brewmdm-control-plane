package customattribute

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// definitionTypes maps each published definition to its value type.
func definitionTypes(raw []byte) (map[string]string, error) {
	set, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
	if err != nil {
		return nil, ErrUnavailable
	}
	types := make(map[string]string, len(set.Definitions))
	for _, definition := range set.Definitions {
		types[definition.DefinitionID] = definition.ValueType
	}
	return types, nil
}

//go:embed script-limits.v1.json
var scriptLimitsJSON []byte

// ScriptLimits bound a script that computes a custom attribute value on each
// Mac. script-limits.v1.json is the only source of every number here. It
// carries the attribute purpose of the protocol's managed-script-limits.v1.json
// and must keep equal to it: the agent enforces the same numbers from the
// signed entry, and the control plane refuses what the agent would refuse.
type ScriptLimits struct {
	Interpreters            []string
	MaximumScripts          int
	BodyMaximumBytes        int
	IntervalMinimumSeconds  int64
	IntervalMaximumSeconds  int64
	IntervalDefaultSeconds  int64
	TimeoutMilliseconds     int64
	OutputBytesPerStream    int64
	StringValueMaximumBytes int
	IntegerValueMaximum     int64
}

var (
	// ErrSupersededScript means a result names a script revision that is not the
	// definition's current one. A late result is evidence, never a current value.
	ErrSupersededScript = errors.New("custom attribute script result is for a superseded revision")

	scriptFailures = []string{
		"exited-nonzero", "signalled", "timed-out", "cancelled", "output-unavailable", "truncated",
		"unparseable", "dropped-for-size", "refused-not-authorised", "refused-interpreter-unavailable", "refused-containment-unavailable",
	}
)

// maskedOutput is what the Mac puts in place of a secret, or of text that looks
// like one, before it reports a script's output.
const maskedOutput = "[REDACTED]"

// ScriptFailures lists the closed set of reasons a run can fail to yield a value.
func ScriptFailures() []string { return slices.Clone(scriptFailures) }

// ScriptLimitsV1 reads the embedded limits strictly.
func ScriptLimitsV1() (ScriptLimits, error) { return parseScriptLimits(scriptLimitsJSON) }

func parseScriptLimits(raw []byte) (ScriptLimits, error) {
	invalid := errors.New("invalid custom attribute script limits")
	var document struct {
		FormatVersion           *int64    `json:"formatVersion"`
		Interpreters            *[]string `json:"interpreters"`
		MaximumScripts          *int64    `json:"maximumScripts"`
		BodyMaximumBytes        *int64    `json:"bodyMaximumBytes"`
		IntervalMinimumSeconds  *int64    `json:"intervalMinimumSeconds"`
		IntervalMaximumSeconds  *int64    `json:"intervalMaximumSeconds"`
		IntervalDefaultSeconds  *int64    `json:"intervalDefaultSeconds"`
		TimeoutMilliseconds     *int64    `json:"timeoutMilliseconds"`
		OutputBytesPerStream    *int64    `json:"outputBytesPerStream"`
		StringValueMaximumBytes *int64    `json:"stringValueMaximumBytes"`
		IntegerValueMaximum     *int64    `json:"integerValueMaximum"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil {
		return ScriptLimits{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ScriptLimits{}, invalid
	}
	for _, member := range []*int64{document.FormatVersion, document.MaximumScripts, document.BodyMaximumBytes, document.IntervalMinimumSeconds, document.IntervalMaximumSeconds, document.IntervalDefaultSeconds, document.TimeoutMilliseconds, document.OutputBytesPerStream, document.StringValueMaximumBytes, document.IntegerValueMaximum} {
		if member == nil {
			return ScriptLimits{}, invalid
		}
	}
	if document.Interpreters == nil || *document.FormatVersion != 1 || len(*document.Interpreters) == 0 {
		return ScriptLimits{}, invalid
	}
	out := ScriptLimits{
		Interpreters:            slices.Clone(*document.Interpreters),
		MaximumScripts:          int(*document.MaximumScripts),
		BodyMaximumBytes:        int(*document.BodyMaximumBytes),
		IntervalMinimumSeconds:  *document.IntervalMinimumSeconds,
		IntervalMaximumSeconds:  *document.IntervalMaximumSeconds,
		IntervalDefaultSeconds:  *document.IntervalDefaultSeconds,
		TimeoutMilliseconds:     *document.TimeoutMilliseconds,
		OutputBytesPerStream:    *document.OutputBytesPerStream,
		StringValueMaximumBytes: int(*document.StringValueMaximumBytes),
		IntegerValueMaximum:     *document.IntegerValueMaximum,
	}
	if out.MaximumScripts < 1 || out.BodyMaximumBytes < 1 || out.IntervalMinimumSeconds < 1 ||
		out.IntervalMaximumSeconds < out.IntervalMinimumSeconds ||
		out.IntervalDefaultSeconds < out.IntervalMinimumSeconds || out.IntervalDefaultSeconds > out.IntervalMaximumSeconds ||
		out.TimeoutMilliseconds < 1 || out.OutputBytesPerStream < 1 || out.StringValueMaximumBytes < 1 ||
		out.IntegerValueMaximum < 1 {
		return ScriptLimits{}, invalid
	}
	return out, nil
}

// Script computes one attribute's value on every Mac. Authoring supplies the
// interpreter, the body, who the script runs as and, optionally, the interval;
// revision is read-only. RunAs is empty for a script that was written before
// that choice: no Mac runs it until an administrator makes one.
// A script revision is immutable: any change publishes the next revision.
type Script struct {
	RunAs           string `json:"runAs,omitempty"`
	Interpreter     string `json:"interpreter"`
	Body            string `json:"body"`
	IntervalSeconds int64  `json:"intervalSeconds,omitempty"`
	Revision        uint64 `json:"revision,omitempty"`
}

// validScripts checks the authored scripts against the limits and returns the
// scripts with the interval defaulted.
func validScripts(definitions []Definition) (map[string]Script, error) {
	limits, err := ScriptLimitsV1()
	if err != nil {
		return nil, ErrUnavailable
	}
	scripts := map[string]Script{}
	for _, definition := range definitions {
		script := definition.Script
		if script == nil {
			continue
		}
		// Results are matched by lower-case ID. A byte order mark hides the
		// interpreter line from macOS. Never normalise an author's script bytes.
		if definition.DefinitionID != strings.ToLower(definition.DefinitionID) {
			return nil, ErrInvalidInput
		}
		if strings.HasPrefix(script.Body, "\xef\xbb\xbf") {
			return nil, ErrScriptBodyMark
		}
		if len(scripts) >= limits.MaximumScripts || !slices.Contains([]string{"", protocol.ScriptWorkV1RunAsRoot, protocol.ScriptWorkV1RunAsSignedInUser}, script.RunAs) || !slices.Contains(limits.Interpreters, script.Interpreter) ||
			script.Body == "" || len(script.Body) > limits.BodyMaximumBytes || !utf8.ValidString(script.Body) || bytes.IndexByte([]byte(script.Body), 0) >= 0 {
			return nil, ErrInvalidInput
		}
		interval := script.IntervalSeconds
		if interval == 0 {
			interval = limits.IntervalDefaultSeconds
		}
		if interval < limits.IntervalMinimumSeconds || interval > limits.IntervalMaximumSeconds {
			return nil, ErrInvalidInput
		}
		scripts[definition.DefinitionID] = Script{RunAs: script.RunAs, Interpreter: script.Interpreter, Body: script.Body, IntervalSeconds: interval}
	}
	return scripts, nil
}

type scriptRow struct {
	scriptID  uuid.UUID
	revision  int64
	active    bool
	valueType string
	Script
}

type querier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

// currentScripts returns the latest revision of every definition that has ever
// had a script, retired ones included.
func currentScripts(ctx context.Context, tx querier) (map[string]scriptRow, error) {
	rows, err := tx.Query(ctx, `SELECT latest.definition_id,latest.script_id,latest.revision,latest.interpreter,latest.body,latest.interval_seconds,COALESCE(latest.run_as,''),
		CASE WHEN latest.body IS NOT NULL THEN published.canonical_document END
		FROM (SELECT DISTINCT ON (definition_id) * FROM custom_attribute_scripts ORDER BY definition_id,revision DESC) latest
		JOIN custom_attribute_definition_sets published ON published.id=latest.set_id`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	current := map[string]scriptRow{}
	for rows.Next() {
		var definitionID uuid.UUID
		var row scriptRow
		var interpreter, body *string
		var interval *int64
		var raw []byte
		if err := rows.Scan(&definitionID, &row.scriptID, &row.revision, &interpreter, &body, &interval, &row.RunAs, &raw); err != nil {
			return nil, ErrUnavailable
		}
		if body != nil && interpreter != nil && interval != nil {
			// The immutable set that published this revision fixes its result type.
			types, err := definitionTypes(raw)
			if err != nil || types[definitionID.String()] == "" {
				return nil, ErrUnavailable
			}
			row.valueType = types[definitionID.String()]
			row.active, row.Interpreter, row.Body, row.IntervalSeconds = true, *interpreter, *body, *interval
		}
		current[definitionID.String()] = row
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return current, nil
}

// withScripts returns the definitions with the script each one currently has,
// its revision and defaulted interval included.
func withScripts(definitions []Definition, current map[string]scriptRow) []Definition {
	out := make([]Definition, len(definitions))
	for i, definition := range definitions {
		definition.Script = nil
		if row, ok := current[definition.DefinitionID]; ok && row.active {
			definition.Script = &Script{RunAs: row.RunAs, Interpreter: row.Interpreter, Body: row.Body, IntervalSeconds: row.IntervalSeconds, Revision: uint64(row.revision)} // #nosec G115 -- revision is a positive bigint.
		}
		out[i] = definition
	}
	return out
}

// requireScriptAuthority is the authority to add, change or remove a script.
// Only Owners and Admins hold scripts.manage. An agent credential keeps the
// custom-attributes.manage grant of its route, and its issuing Owner must hold
// scripts.manage too.
func requireScriptAuthority(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) error {
	var err error
	if session.AgentGrant != nil {
		err = auth.RequireAgentGrant(ctx, tx, session, authz.CustomAttributesManage, true, authz.ScriptsManage)
	} else {
		userID, userErr := canonicalid.Read(session.UserID)
		sessionID, sessionErr := canonicalid.Read(session.ID)
		if session.Scope != authz.GeneralSession || userErr != nil || sessionErr != nil {
			return ErrForbidden
		}
		err = auth.RequireFleetSessionCapability(ctx, tx, userID, sessionID, now, authz.ScriptsManage, false)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// scriptChanges lists the definitions whose script differs between the current
// revisions and the authored ones: added, changed or removed.
func scriptChanges(current map[string]scriptRow, authored map[string]Script, definitions []Definition) []string {
	changed := []string{}
	for _, definition := range definitions {
		id := definition.DefinitionID
		script, scripted := authored[id]
		if !scripted {
			continue
		}
		row, ok := current[id]
		if !ok || !row.active || row.valueType != definition.ValueType || row.RunAs != script.RunAs || row.Interpreter != script.Interpreter || row.Body != script.Body || row.IntervalSeconds != script.IntervalSeconds {
			changed = append(changed, id)
		}
	}
	for id, row := range current {
		if _, kept := authored[id]; !kept && row.active {
			changed = append(changed, id)
		}
	}
	slices.Sort(changed)
	return changed
}

// publishScripts writes the next immutable revision for every changed script,
// in the transaction that publishes the definition set it belongs to. A script
// removed from a definition, or with its definition, is retired by a revision
// with no body. Values an earlier revision produced become stale at once: they
// no longer describe what the current script would report.
func publishScripts(ctx context.Context, tx pgx.Tx, setID uuid.UUID, at time.Time, current map[string]scriptRow, authored map[string]Script, changed []string) error {
	limits, err := ScriptLimitsV1()
	if err != nil {
		return ErrUnavailable
	}
	for _, id := range changed {
		definitionID, err := canonicalid.Read(id)
		if err != nil {
			return ErrInvalidInput
		}
		row, existed := current[id]
		scriptID, revision := uuid.New(), int64(1)
		if existed {
			scriptID, revision = row.scriptID, row.revision+1
		}
		if script, ok := authored[id]; ok {
			_, err = tx.Exec(ctx, `INSERT INTO custom_attribute_scripts(definition_id,revision,script_id,set_id,interpreter,body,interval_seconds,timeout_milliseconds,output_bytes_per_stream,created_at,run_as) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''))`,
				definitionID, revision, scriptID, setID, script.Interpreter, script.Body, script.IntervalSeconds, limits.TimeoutMilliseconds, limits.OutputBytesPerStream, at, script.RunAs)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO custom_attribute_scripts(definition_id,revision,script_id,set_id,created_at) VALUES($1,$2,$3,$4,$5)`, definitionID, revision, scriptID, setID, at)
		}
		if err != nil {
			return ErrUnavailable
		}
		if _, err = tx.Exec(ctx, `UPDATE custom_attribute_values SET stale=true WHERE definition_id=$1 AND source='script' AND NOT stale`, definitionID); err != nil {
			return ErrUnavailable
		}
	}
	return nil
}

// scriptedDefinitions lists the definitions whose current revision has a script.
func scriptedDefinitions(ctx context.Context, tx querier) (map[string]bool, error) {
	current, err := currentScripts(ctx, tx)
	if err != nil {
		return nil, err
	}
	scripted := map[string]bool{}
	for id, row := range current {
		if row.active {
			scripted[id] = true
		}
	}
	return scripted, nil
}

// ActiveScript is one attribute script as a signed entry carries it. The
// definition's type is the type the result must match.
type ActiveScript struct {
	ScriptID     string
	Revision     uint64
	DefinitionID string
	ValueType    string
	// RunAs is empty until an administrator chooses who the script runs as.
	RunAs                string
	Interpreter          string
	Body                 string
	IntervalSeconds      int64
	TimeoutMilliseconds  int64
	OutputBytesPerStream int64
}

// Publication updates the singleton before appending a set and its scripts.
// Take the matching shared lock before reading either, through the caller's commit.
func lockPublication(ctx context.Context, tx pgx.Tx) error {
	var revision int64
	if err := tx.QueryRow(ctx, `SELECT current_revision FROM custom_attribute_state WHERE singleton FOR SHARE`).Scan(&revision); err != nil {
		return ErrUnavailable
	}
	return nil
}

// ActiveScripts returns the current revision of every attribute script that
// has not been retired, ordered by script ID.
// Every enrolled device receives all of them: attribute definitions are global.
func ActiveScripts(ctx context.Context, tx pgx.Tx) ([]ActiveScript, error) {
	if tx == nil || ctx == nil {
		return nil, ErrInvalidInput
	}
	if err := lockPublication(ctx, tx); err != nil {
		return nil, err
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT canonical_document FROM custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1`).Scan(&raw); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return []ActiveScript{}, nil
		}
		return nil, ErrUnavailable
	}
	types, err := definitionTypes(raw)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT definition_id,script_id,latest.revision,COALESCE(run_as,''),interpreter,body,interval_seconds,timeout_milliseconds,output_bytes_per_stream,published.canonical_document
		FROM (SELECT DISTINCT ON (definition_id) * FROM custom_attribute_scripts ORDER BY definition_id,revision DESC) AS latest
		JOIN custom_attribute_definition_sets published ON published.id=latest.set_id
		WHERE body IS NOT NULL ORDER BY script_id`)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	scripts := []ActiveScript{}
	for rows.Next() {
		var definitionID, scriptID uuid.UUID
		var item ActiveScript
		var revision int64
		if err := rows.Scan(&definitionID, &scriptID, &revision, &item.RunAs, &item.Interpreter, &item.Body, &item.IntervalSeconds, &item.TimeoutMilliseconds, &item.OutputBytesPerStream, &raw); err != nil || revision < 1 {
			return nil, ErrUnavailable
		}
		item.DefinitionID, item.ScriptID, item.Revision = definitionID.String(), scriptID.String(), uint64(revision)
		valueType, published := types[item.DefinitionID]
		if !published {
			continue
		}
		bound, err := definitionTypes(raw)
		if err != nil || bound[item.DefinitionID] != valueType {
			return nil, ErrUnavailable
		}
		item.ValueType = valueType
		scripts = append(scripts, item)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return scripts, nil
}

// ScriptResult is what one run of an attribute script reported for one device,
// after the caller has matched it to the issued entry. Failure is empty for a
// value and one of ScriptFailures otherwise; a failed run carries no value.
type ScriptResult struct {
	DefinitionID   string
	ScriptRevision uint64
	ValueType      string
	Value          any
	StartedAt      time.Time
	Failure        string
}

// ApplyScriptResult records one run. A value replaces the stored one and clears
// the stale mark, unless nobody has chosen who the script runs as: no Mac renews
// that value, so it is stored stale. A failure records its reason and keeps the
// last good value, marked stale, so a group rule or report never reads it as
// current. A result older than the stored attempt, or for a script revision older
// than the stored one, changes nothing. A value that the Mac masked is not what
// the script printed, so it is recorded as a failure. A result for a revision that
// is not the definition's current one is refused with ErrSupersededScript.
func (s *Service) ApplyScriptResult(ctx context.Context, deviceID string, result ScriptResult) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrInvalidInput
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return ApplyScriptResultTx(ctx, tx, deviceID, result)
	})
}

// ApplyScriptResultTx applies an issuance-matched observation in the caller's
// transaction, so run evidence and inventory commit or roll back together.
// ErrSupersededScript leaves the transaction usable for historical evidence.
func ApplyScriptResultTx(ctx context.Context, tx pgx.Tx, deviceID string, result ScriptResult) error {
	if tx == nil || ctx == nil || result.ScriptRevision == 0 || result.ScriptRevision > math.MaxInt64 {
		return ErrInvalidInput
	}
	device, err := canonicalid.Read(deviceID)
	definition, definitionErr := canonicalid.Read(result.DefinitionID)
	if err != nil || definitionErr != nil {
		return ErrInvalidInput
	}
	if text, ok := result.Value.(string); ok && result.Failure == "" && strings.Contains(text, maskedOutput) {
		result.Value, result.Failure = nil, "output-unavailable"
	}
	var encoded []byte
	if result.Failure == "" {
		if encoded, err = scriptValueJSON(result.ValueType, result.Value); err != nil {
			return err
		}
	} else if !slices.Contains(scriptFailures, result.Failure) || result.Value != nil {
		return ErrInvalidInput
	}
	if err := lockPublication(ctx, tx); err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	startedAt := result.StartedAt.UTC()
	if startedAt.IsZero() || startedAt.After(now.Add(futureSkew)) {
		return ErrInvalidInput
	}
	if startedAt.After(now) {
		startedAt = now
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT canonical_document FROM custom_attribute_definition_sets ORDER BY revision DESC LIMIT 1`).Scan(&raw); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidInput
		}
		return ErrUnavailable
	}
	types, err := definitionTypes(raw)
	if err != nil {
		return err
	}
	var revision int64
	var body *string
	var unrenewed bool
	if err := tx.QueryRow(ctx, `SELECT script.revision,script.body,script.run_as IS NULL,published.canonical_document
		FROM custom_attribute_scripts script JOIN custom_attribute_definition_sets published ON published.id=script.set_id
		WHERE script.definition_id=$1 ORDER BY script.revision DESC LIMIT 1`, definition).Scan(&revision, &body, &unrenewed, &raw); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidInput
		}
		return ErrUnavailable
	}
	if body == nil || uint64(revision) != result.ScriptRevision { // #nosec G115 -- revision is a positive bigint.
		return ErrSupersededScript
	}
	bound, err := definitionTypes(raw)
	if err != nil {
		return err
	}
	if bound[result.DefinitionID] != types[result.DefinitionID] {
		return ErrSupersededScript
	}
	if types[result.DefinitionID] != result.ValueType || result.ValueType == "" {
		return ErrInvalidInput
	}
	// The newest attempt wins, and a later revision outranks an earlier one.
	const guard = `WHERE custom_attribute_values.script_revision IS NULL OR custom_attribute_values.script_revision<EXCLUDED.script_revision OR (custom_attribute_values.script_revision=EXCLUDED.script_revision AND custom_attribute_values.last_attempt_at<EXCLUDED.last_attempt_at)`
	if result.Failure == "" {
		_, err = tx.Exec(ctx, `INSERT INTO custom_attribute_values(device_id,definition_id,value_type,value,collected_at,accepted_at,source,stale,script_revision,last_attempt_at,last_error) VALUES($1,$2,$3,$4::jsonb,$5,clock_timestamp(),'script',$7,$6,$5,NULL) ON CONFLICT(device_id,definition_id) DO UPDATE SET value_type=EXCLUDED.value_type,value=EXCLUDED.value,collected_at=EXCLUDED.collected_at,accepted_at=EXCLUDED.accepted_at,source='script',stale=EXCLUDED.stale,script_revision=EXCLUDED.script_revision,last_attempt_at=EXCLUDED.last_attempt_at,last_error=NULL `+guard,
			device, definition, result.ValueType, encoded, startedAt, revision, unrenewed)
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO custom_attribute_values(device_id,definition_id,value_type,value,collected_at,accepted_at,source,stale,script_revision,last_attempt_at,last_error) VALUES($1,$2,$3,'null'::jsonb,$4,clock_timestamp(),'script',true,$5,$4,$6) ON CONFLICT(device_id,definition_id) DO UPDATE SET accepted_at=EXCLUDED.accepted_at,source='script',stale=true,script_revision=EXCLUDED.script_revision,last_attempt_at=EXCLUDED.last_attempt_at,last_error=EXCLUDED.last_error `+guard,
			device, definition, result.ValueType, startedAt, revision, result.Failure)
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// scriptValueJSON encodes a value the way the protocol's attribute value
// admits it: text without control characters, an integer a JSON number holds
// exactly, a boolean, or a UTC date-time to the second.
func scriptValueJSON(valueType string, value any) ([]byte, error) {
	limits, err := ScriptLimitsV1()
	if err != nil {
		return nil, ErrUnavailable
	}
	switch valueType {
	case "string":
		text, ok := value.(string)
		if !ok || len(text) > limits.StringValueMaximumBytes || !utf8.ValidString(text) {
			return nil, ErrInvalidInput
		}
		for _, r := range text {
			if r <= 0x08 || (r >= 0x0B && r <= 0x1F) || (r >= 0x7F && r <= 0x9F) || r == utf8.RuneError {
				return nil, ErrInvalidInput
			}
		}
		return json.Marshal(text)
	case "integer":
		var number int64
		switch typed := value.(type) {
		case int:
			number = int64(typed)
		case int64:
			number = typed
		case float64:
			if typed != math.Trunc(typed) || math.Abs(typed) > float64(limits.IntegerValueMaximum) {
				return nil, ErrInvalidInput
			}
			number = int64(typed)
		default:
			return nil, ErrInvalidInput
		}
		if number > limits.IntegerValueMaximum || number < -limits.IntegerValueMaximum {
			return nil, ErrInvalidInput
		}
		return json.Marshal(number)
	case "boolean":
		flag, ok := value.(bool)
		if !ok {
			return nil, ErrInvalidInput
		}
		return json.Marshal(flag)
	case "date-time":
		text, ok := value.(string)
		if !ok {
			return nil, ErrInvalidInput
		}
		if _, err := time.Parse("2006-01-02T15:04:05Z", text); err != nil {
			return nil, ErrInvalidInput
		}
		return json.Marshal(text)
	}
	return nil, fmt.Errorf("%w: unknown value type", ErrInvalidInput)
}
