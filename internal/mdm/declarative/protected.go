package declarative

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// Protected relay headers (#1723). Apple's network.relay declaration carries
// its authentication header inline on the device wire, under
// Relays[].AdditionalHTTPHeaderFields. The ordinary payload admission still
// refuses a credential-named header; this file is the one other route:
//
//   - the author supplies the value beside the payload, as a ProtectedValueInput;
//   - the stored revision payload holds a server-made reference in the header's
//     place, so every ordinary read, diff, export and audit event is value-free,
//     and no read shows the reference either;
//   - the value is sealed in mdm_declaration_protected_values, bound to its row,
//     its declaration, its relay position and its header name, and is opened only
//     while the declaration is served to its enrolled device.
//
// A client never sends a reference: reference text anywhere in a supplied payload
// is refused. A later save names each stored protected header it keeps, replaces
// or removes, and is refused when it passes over one.

// ProtectedValueCustody seals and opens protected values on the caller's
// transaction, so neither needs a second connection.
// *crypto.InstanceDEKManager satisfies it.
type ProtectedValueCustody interface {
	SealMDMDeclarationProtectedValuesInTx(context.Context, pgx.Tx, []brewcrypto.MDMDeclarationProtectedValue) ([]brewcrypto.SealedFileVaultSecret, error)
	OpenMDMDeclarationProtectedValuesInTx(context.Context, pgx.Tx, []brewcrypto.SealedMDMDeclarationProtectedValue) ([][]byte, error)
	MDMRelaySaveReceiptInTx(context.Context, pgx.Tx, [sha256.Size]byte, [sha256.Size]byte, []byte) ([sha256.Size]byte, error)
}

// ErrProtectedValueUnavailable is a fixed refusal: protected custody is not
// configured, or a stored value could not be opened. It never names a value.
var ErrProtectedValueUnavailable = errors.New("declarative protected value is unavailable")

// protectedServeError is a served declaration whose protected value could not be
// opened. It names the declaration. Permanent means no retry can help: the stored
// value is absent or does not authenticate. The error is then also
// ErrDeclarationNotFound, so the device is answered as for any other withheld
// declaration and goes on to fetch its others. Custody that is missing or unusable
// is the server's own fault and not permanent: the device retries and keeps what
// it has, so a misconfigured server does not withdraw relays from a fleet. A
// database fault is returned as it is, and is retried too.
type protectedServeError struct {
	identifier string
	permanent  bool
}

func (e *protectedServeError) Error() string {
	return fmt.Sprintf("declaration %q: %v", e.identifier, ErrProtectedValueUnavailable)
}

func (e *protectedServeError) Unwrap() []error {
	if e.permanent {
		return []error{ErrProtectedValueUnavailable, ErrDeclarationNotFound}
	}
	return []error{ErrProtectedValueUnavailable}
}

const (
	protectedRelayType       = "com.apple.configuration.network.relay"
	protectedReferencePrefix = auditexport.ProtectedReferencePrefix
)

// ProtectedValueInput is one decision about one protected relay header. Exactly
// one of Value, Keep and Remove is set. A value or a keep selects
// Relays[RelayIndex] of the supplied payload, which must not hold the header; a
// keep or a remove names a protected header of the stored revision at the same
// index. A kept value stays with its relay: the relay's URLs must be unchanged.
type ProtectedValueInput struct {
	RelayIndex int
	Header     string
	Value      string
	Keep       bool
	Remove     bool
}

// Causes of a refusal that names one protected header of the stored revision.
const (
	// ProtectedHeaderDecisionRequired: the save says nothing about the header.
	ProtectedHeaderDecisionRequired = "protected-header-decision-required"
	// ProtectedHeaderValueRequired: the save keeps the header on a relay whose
	// URLs changed, so its value must be supplied again.
	ProtectedHeaderValueRequired = "protected-header-value-required"
)

// ProtectedHeaderError carries a fixed cause and a key path, with the relay
// index as a segment, never a value.
type ProtectedHeaderError struct{ Cause, KeyPath string }

func (e *ProtectedHeaderError) Error() string { return e.Cause + " at " + e.KeyPath }

func protectedHeaderRefusal(cause string, key protectedHeaderKey, name string) error {
	return fmt.Errorf("%w: %w", errDeclarationValidation, &ProtectedHeaderError{Cause: cause, KeyPath: "Relays." + strconv.Itoa(key.relay) + ".AdditionalHTTPHeaderFields." + name})
}

// OperatorProtectedHeaderRefusal returns the protected header refusal an
// operator error carries.
func OperatorProtectedHeaderRefusal(err error) (PayloadRefusal, bool) {
	var refused *ProtectedHeaderError
	if !errors.Is(err, ErrOperatorInvalidRequest) || !errors.As(err, &refused) {
		return PayloadRefusal{}, false
	}
	return PayloadRefusal{Cause: refused.Cause, KeyPath: refused.KeyPath}, true
}

var headerToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// refusedHeaderNames are the hop-by-hop and message framing fields, which belong
// to the device's own HTTP connection and can never be a relay credential.
// Proxy-Authorization is not one of them here: it is how a relay is
// authenticated.
var refusedHeaderNames = []string{
	"capsule-protocol", "connection", "content-encoding", "content-length", "content-type", "expect", "host", "http2-settings",
	"keep-alive", "max-forwards", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
}

func validProtectedHeader(name string, maximum uint64) bool {
	return uint64(len(name)) <= maximum && headerToken.MatchString(name) && !slices.Contains(refusedHeaderNames, strings.ToLower(name))
}

// validProtectedValue admits printable ASCII with no space at either end, the
// interoperable form of an HTTP field value, and never reference text.
func validProtectedValue(value string, maximum uint64) bool {
	if value == "" || uint64(len(value)) > maximum || strings.TrimSpace(value) != value || referenceText(value) {
		return false
	}
	for _, character := range []byte(value) {
		if character < 0x20 || character > 0x7e {
			return false
		}
	}
	return true
}

// referenceText reports whether a string holds the reference marker, in any case.
func referenceText(text string) bool {
	return strings.Contains(strings.ToUpper(text), protectedReferencePrefix)
}

// holdsReferenceText reports whether any key or string of a decoded payload
// holds the reference marker. It reads decoded strings, so a JSON escape cannot
// spell the marker past it.
func holdsReferenceText(value any) bool {
	switch typed := value.(type) {
	case string:
		return referenceText(typed)
	case map[string]any:
		for key, child := range typed {
			if referenceText(key) || holdsReferenceText(child) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(typed, holdsReferenceText)
	}
	return false
}

// protectedReference returns the id of a well-formed reference string.
func protectedReference(text string) (uuid.UUID, bool) {
	rest, ok := strings.CutPrefix(text, protectedReferencePrefix)
	if !ok {
		return uuid.Nil, false
	}
	id, err := canonicalid.Read(rest)
	if err != nil {
		return uuid.Nil, false
	}
	return id, true
}

// protectedReferenceAt reports whether a value of a free-form member sits where
// a protected reference is allowed: a relay's AdditionalHTTPHeaderFields.
func protectedReferenceAt(declarationType, parentPath string, raw any) bool {
	if declarationType != protectedRelayType || !relayHeaderPath.MatchString(parentPath) {
		return false
	}
	text, ok := raw.(string)
	if !ok {
		return false
	}
	_, ok = protectedReference(text)
	return ok
}

var relayHeaderPath = regexp.MustCompile(`^Relays\[[0-9]+\]\.AdditionalHTTPHeaderFields$`)

func decodeUseNumber(raw []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var payload map[string]any
	if err := decoder.Decode(&payload); err != nil || payload == nil {
		return nil, errors.New("declaration payload must be a JSON object")
	}
	return payload, nil
}

func encodeNoEscape(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buffer.Bytes(), "\n"), nil
}

// protectedHeaderKey identifies one header of one relay, ignoring header case.
type protectedHeaderKey struct {
	relay  int
	header string
}

func headerKey(relay int, name string) protectedHeaderKey {
	return protectedHeaderKey{relay: relay, header: strings.ToLower(name)}
}

// storedHeader is one protected header of a stored payload.
type storedHeader struct {
	name       string
	id         uuid.UUID
	dictionary map[string]any
}

func payloadRelay(payload map[string]any, index int) (map[string]any, bool) {
	relays, _ := payload["Relays"].([]any)
	if index < 0 || index >= len(relays) {
		return nil, false
	}
	relay, ok := relays[index].(map[string]any)
	return relay, ok
}

// storedHeaders returns every protected header of a stored relay payload.
func storedHeaders(payload map[string]any) map[protectedHeaderKey]storedHeader {
	out := map[protectedHeaderKey]storedHeader{}
	relays, _ := payload["Relays"].([]any)
	for index := range relays {
		relay, _ := payloadRelay(payload, index)
		dictionary, _ := relay["AdditionalHTTPHeaderFields"].(map[string]any)
		for name, value := range dictionary {
			text, _ := value.(string)
			if id, ok := protectedReference(text); ok {
				out[headerKey(index, name)] = storedHeader{name: name, id: id, dictionary: dictionary}
			}
		}
	}
	return out
}

// hasProtectedHeaders reports whether a stored revision holds a protected header.
func hasProtectedHeaders(declarationType string, stored []byte) bool {
	if declarationType != protectedRelayType || len(stored) == 0 {
		return false
	}
	payload, err := decodeUseNumber(stored)
	return err != nil || len(storedHeaders(payload)) > 0
}

// protectedRow is one value to seal, under the id its reference names.
type protectedRow struct {
	id     uuid.UUID
	relay  int
	header string
	value  string
}

// protectedPlan is the outcome of judging one save: the payload to store, the
// values to seal beside it, and whether it removes a protected header.
type protectedPlan struct {
	payload []byte
	rows    []protectedRow
	removes bool
}

// planProtected judges one save against the current revision's payload (nil on
// a create) and puts a reference where each kept or new value belongs. It reads
// and writes nothing. The caller holds the declaration lock, stores the plan's
// payload as it is and seals its rows in the same transaction.
func planProtected(declarationType string, raw, current []byte, inputs []ProtectedValueInput) (protectedPlan, error) {
	refuse := func() (protectedPlan, error) {
		return protectedPlan{}, fmt.Errorf("%w: protected values are not admitted here", errDeclarationValidation)
	}
	payload, err := decodeUseNumber(raw)
	if err != nil || holdsReferenceText(payload) {
		return refuse()
	}
	stored := map[protectedHeaderKey]storedHeader{}
	var before map[string]any
	if declarationType == protectedRelayType && len(current) > 0 {
		if before, err = decodeUseNumber(current); err != nil {
			return protectedPlan{}, ErrProtectedValueUnavailable
		}
		stored = storedHeaders(before)
	}
	if len(inputs) == 0 && len(stored) == 0 {
		return protectedPlan{payload: raw}, nil
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		return protectedPlan{}, ErrProtectedValueUnavailable
	}
	if declarationType != protectedRelayType || uint64(len(inputs)) > limits.DeclarationProtectedValueItems {
		return refuse()
	}
	decided := map[protectedHeaderKey]struct{}{}
	for _, input := range inputs {
		key := headerKey(input.RelayIndex, input.Header)
		_, repeated := decided[key]
		if repeated || input.RelayIndex < 0 || !validProtectedHeader(input.Header, limits.DeclarationProtectedHeaderUTF8Bytes) {
			return refuse()
		}
		if input.Keep || input.Remove {
			if _, held := stored[key]; !held || input.Keep == input.Remove || input.Value != "" {
				return refuse()
			}
		} else if !validProtectedValue(input.Value, limits.DeclarationProtectedValueUTF8Bytes) {
			return refuse()
		}
		decided[key] = struct{}{}
	}
	if key, missed := firstUndecided(stored, decided); missed {
		return protectedPlan{}, protectedHeaderRefusal(ProtectedHeaderDecisionRequired, key, stored[key].name)
	}
	plan := protectedPlan{}
	for _, input := range inputs {
		key := headerKey(input.RelayIndex, input.Header)
		if input.Remove {
			plan.removes = true
			continue
		}
		relay, ok := payloadRelay(payload, input.RelayIndex)
		if !ok {
			return refuse()
		}
		name, id := input.Header, uuid.New()
		if input.Keep {
			was, _ := payloadRelay(before, input.RelayIndex)
			if !sameRelayURLs(was, relay) {
				return protectedPlan{}, protectedHeaderRefusal(ProtectedHeaderValueRequired, key, stored[key].name)
			}
			name, id = stored[key].name, stored[key].id
		}
		// The relay adds these headers to each request, whichever of the
		// relay's transports it uses. Removal does not carry a header forward.
		for _, field := range [...]string{"HTTP2RelayURL", "HTTP3RelayURL"} {
			if rawURL, present := relay[field]; present {
				text, _ := rawURL.(string)
				if reason := serverURLRefusal(text, true, true); reason != "" {
					return protectedPlan{}, fmt.Errorf("%w: Relays[%d].%s: %s", errDeclarationValidation, input.RelayIndex, field, reason)
				}
			}
		}
		if !input.Keep {
			plan.rows = append(plan.rows, protectedRow{id: id, relay: input.RelayIndex, header: name, value: input.Value})
		}
		member, present := relay["AdditionalHTTPHeaderFields"]
		if !present {
			member = map[string]any{}
			relay["AdditionalHTTPHeaderFields"] = member
		}
		dictionary, ok := member.(map[string]any)
		if !ok {
			return refuse()
		}
		for existing := range dictionary {
			if strings.EqualFold(existing, name) {
				return refuse() // the header is also in the payload.
			}
		}
		dictionary[name] = protectedReferencePrefix + id.String()
	}
	if repeatsHeader(payload) {
		return refuse()
	}
	if plan.payload, err = encodeNoEscape(payload); err != nil {
		return refuse()
	}
	return plan, nil
}

// firstUndecided returns the first stored protected header, in relay and name
// order, that a save says nothing about.
func firstUndecided(stored map[protectedHeaderKey]storedHeader, decided map[protectedHeaderKey]struct{}) (protectedHeaderKey, bool) {
	var missed []protectedHeaderKey
	for key := range stored {
		if _, ok := decided[key]; !ok {
			missed = append(missed, key)
		}
	}
	if len(missed) == 0 {
		return protectedHeaderKey{}, false
	}
	sort.Slice(missed, func(left, right int) bool {
		if missed[left].relay != missed[right].relay {
			return missed[left].relay < missed[right].relay
		}
		return missed[left].header < missed[right].header
	})
	return missed[0], true
}

// sameRelayURLs reports whether a relay still sends to the same place. A kept
// value is never redirected, whether by a changed URL or by a relay inserted
// before it: its value must be supplied again.
func sameRelayURLs(before, after map[string]any) bool {
	return reflect.DeepEqual(before["HTTP2RelayURL"], after["HTTP2RelayURL"]) && reflect.DeepEqual(before["HTTP3RelayURL"], after["HTTP3RelayURL"])
}

// repeatsHeader reports whether a relay that carries a protected header names
// any header twice, ignoring case, kept ones included.
func repeatsHeader(payload map[string]any) bool {
	for _, header := range storedHeaders(payload) {
		seen := map[string]struct{}{}
		for name := range header.dictionary {
			folded := strings.ToLower(name)
			if _, repeated := seen[folded]; repeated {
				return true
			}
			seen[folded] = struct{}{}
		}
	}
	return false
}

// storeProtected seals the plan's values and inserts them under the save
// transaction, on its connection only.
func storeProtected(ctx context.Context, tx pgx.Tx, custody ProtectedValueCustody, declarationID uuid.UUID, rows []protectedRow) error {
	if len(rows) == 0 {
		return nil
	}
	if custody == nil {
		return ErrProtectedValueUnavailable
	}
	values := make([]brewcrypto.MDMDeclarationProtectedValue, len(rows))
	for index, row := range rows {
		values[index] = brewcrypto.MDMDeclarationProtectedValue{Binding: protectedBinding(row.id, declarationID, row.relay, row.header), Plaintext: []byte(row.value)}
	}
	sealed, err := custody.SealMDMDeclarationProtectedValuesInTx(ctx, tx, values)
	for _, value := range values {
		clear(value.Plaintext)
	}
	if errors.Is(err, brewcrypto.ErrEnvelopeUnavailable) || err == nil && len(sealed) != len(rows) {
		return ErrProtectedValueUnavailable
	}
	if err != nil {
		return err
	}
	for index, row := range rows {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_declaration_protected_values (id, declaration_id, dek_generation, aad_version, nonce, ciphertext, tag) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			row.id, declarationID, sealed[index].DEKGeneration, sealed[index].AADVersion, sealed[index].Nonce, sealed[index].Ciphertext, sealed[index].Tag); err != nil {
			return err
		}
	}
	return nil
}

func protectedBinding(id, declarationID uuid.UUID, relay int, header string) brewcrypto.MDMDeclarationProtectedValueBinding {
	return brewcrypto.MDMDeclarationProtectedValueBinding{ValueID: id.String(), DeclarationID: declarationID.String(), RelayIndex: relay, Header: header}
}

// resolveProtected substitutes each reference of a served relay payload with its
// opened value, reading the envelope once on the caller's transaction. It fails
// closed: reference text is never sent in place of a header.
func resolveProtected(ctx context.Context, tx pgx.Tx, custody ProtectedValueCustody, declarationType, identifier string, raw []byte) ([]byte, error) {
	if declarationType != protectedRelayType {
		return raw, nil
	}
	withheld := &protectedServeError{identifier: identifier, permanent: true}
	unusable := &protectedServeError{identifier: identifier}
	payload, err := decodeUseNumber(raw)
	if err != nil {
		return nil, withheld
	}
	headers := storedHeaders(payload)
	if len(headers) == 0 {
		if holdsReferenceText(payload) {
			return nil, withheld
		}
		return raw, nil
	}
	if custody == nil {
		return nil, unusable
	}
	ids := make([]uuid.UUID, 0, len(headers))
	for _, header := range headers {
		ids = append(ids, header.id)
	}
	rows, err := readProtectedRows(ctx, tx, identifier, ids)
	if err != nil {
		return nil, err
	}
	keys := make([]protectedHeaderKey, 0, len(headers))
	values := make([]brewcrypto.SealedMDMDeclarationProtectedValue, 0, len(headers))
	for key, header := range headers {
		row, ok := rows[header.id]
		if !ok {
			return nil, withheld
		}
		keys = append(keys, key)
		values = append(values, brewcrypto.SealedMDMDeclarationProtectedValue{Binding: protectedBinding(header.id, row.declarationID, key.relay, header.name), Sealed: row.sealed})
	}
	opened, err := custody.OpenMDMDeclarationProtectedValuesInTx(ctx, tx, values)
	switch {
	case errors.Is(err, brewcrypto.ErrProtectedValueInvalid):
		return nil, withheld
	case errors.Is(err, brewcrypto.ErrEnvelopeUnavailable), err == nil && len(opened) != len(keys):
		return nil, unusable
	case err != nil:
		return nil, err
	}
	for index, key := range keys {
		headers[key].dictionary[headers[key].name] = string(opened[index])
		clear(opened[index])
	}
	// Reference text left anywhere else would reach the device as is.
	if holdsReferenceText(payload) {
		return nil, withheld
	}
	return encodeNoEscape(payload)
}

type sealedRow struct {
	declarationID uuid.UUID
	sealed        brewcrypto.SealedFileVaultSecret
}

// readProtectedRows reads the named rows of the declaration with this identifier.
func readProtectedRows(ctx context.Context, tx pgx.Tx, identifier string, ids []uuid.UUID) (map[uuid.UUID]sealedRow, error) {
	rows, err := tx.Query(ctx, `SELECT v.id, v.declaration_id, v.dek_generation, v.aad_version, v.nonce, v.ciphertext, v.tag
FROM mdm_declaration_protected_values v JOIN mdm_declarations d ON d.id = v.declaration_id
WHERE d.identifier = $1 AND v.id = ANY($2::uuid[])`, identifier, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uuid.UUID]sealedRow{}
	for rows.Next() {
		var id uuid.UUID
		var row sealedRow
		if err := rows.Scan(&id, &row.declarationID, &row.sealed.DEKGeneration, &row.sealed.AADVersion, &row.sealed.Nonce, &row.sealed.Ciphertext, &row.sealed.Tag); err != nil {
			return nil, err
		}
		out[id] = row
	}
	return out, rows.Err()
}

// encodeProtectedDecisions preserves the submitted decision order and the
// existing case-insensitive header identity. Its bytes are never persisted.
func encodeProtectedDecisions(inputs []ProtectedValueInput) ([]byte, error) {
	decisions := slices.Clone(inputs)
	for index := range decisions {
		decisions[index].Header = strings.ToLower(decisions[index].Header)
	}
	return json.Marshal(decisions)
}
