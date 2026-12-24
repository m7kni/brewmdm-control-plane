package builderread

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
)

// MaskedPlaceholder replaces a secret-bearing member inside a value that is
// otherwise shown (an array of objects, say). A change whose own path crosses
// a secret-bearing key carries no value at all.
const MaskedPlaceholder = "[masked]"

// ValueChange is one Change plus the configured values on each side, for the
// owner-only diff-with-values read. Masked is true when the path crosses a
// secret-bearing member or either shown container holds one. From and To are
// then both null. The kinds still say which sides exist.
type ValueChange struct {
	Change
	Masked bool            `json:"masked"`
	From   json.RawMessage `json:"from"`
	To     json.RawMessage `json:"to"`
}

// ValueDiff is the diff-with-values between two revisions of one declaration.
// It is only ever produced for a fresh native Owner session (see
// OwnerValueReader); the fleet.read Diff stays value-free.
type ValueDiff struct {
	Declaration Declaration   `json:"declaration"`
	From        RevisionRef   `json:"from"`
	To          RevisionRef   `json:"to"`
	Changes     []ValueChange `json:"changes"`
	Truncated   bool          `json:"truncated"`
}

var jsonNull = json.RawMessage("null")

// payloadTypeKey names the member that gives a payload object its type; path
// masking reads it as a type discriminator and no other value.
const payloadTypeKey = "PayloadType"

// Masking is the secret-masking rule of the diff-with-values. Key masks a
// member by its name; kind is the JSON kind of the member's value ("" when no
// value is at hand), so an exemption meant for a boolean cannot let a string,
// an array or a dictionary through. Path masks
// a member of a payload object of payloadType whatever its name: the
// certificate and key data fields. An object's payload type is its own
// PayloadType member, and for the top-level object also the declaration's
// type. Inline names the member of a payload object whose items are base64
// declaration JSON: each item is decoded and masked with these same rules, and
// an item that does not decode is masked whole (BMC-0434). Key and Path look
// at names, types and kinds, never at what a value contains.
type Masking struct {
	Key    func(key, kind string) bool
	Path   func(payloadType, key string) bool
	Inline func(payloadType, key string) bool
}

func (mask Masking) member(key string, value json.RawMessage, types []string) bool {
	if mask.Key(key, jsonKind(value)) {
		return true
	}
	for _, payloadType := range types {
		if payloadType != "" && mask.Path(payloadType, key) {
			return true
		}
	}
	return false
}

func (mask Masking) inline(key string, types []string) bool {
	for _, payloadType := range types {
		if payloadType != "" && mask.Inline(payloadType, key) {
			return true
		}
	}
	return false
}

// objectTypes is the payload types an object answers to: its own PayloadType
// when that is a string, plus inherited (the declaration type, top level only).
func objectTypes(object map[string]json.RawMessage, inherited string) []string {
	types := []string{inherited}
	var own string
	if raw, found := object[payloadTypeKey]; found && json.Unmarshal(raw, &own) == nil {
		types = append(types, own)
	}
	return types
}

// DiffPayloadsWithValues compares two declaration payload objects like
// DiffPayloads and attaches the old and new values. payloadType is the
// declaration type, the type of the top-level payload. A change whose path
// crosses a masked member on either side reports no value, and a masked
// member inside either shown value withholds both values as well. Masking looks
// at key names, payload types and a value's JSON kind, never at what a value
// contains. The changes stop, truncated set, once their encoded size would
// pass maxChangesBytes (the stable sorted prefix is kept).
func DiffPayloadsWithValues(from, to []byte, payloadType string, mask Masking, maxChangesBytes int) ([]ValueChange, bool, error) {
	if mask.Key == nil || mask.Path == nil || mask.Inline == nil {
		return nil, false, errors.New("masking rule is required")
	}
	changes, truncated, err := DiffPayloads(from, to)
	if err != nil {
		return nil, false, err
	}
	left, _ := decodeObject(from)
	right, _ := decodeObject(to)
	result := make([]ValueChange, 0, len(changes))
	credential := assetstorage.IsCredential(payloadType)
	used := 0
	for _, change := range changes {
		entry := ValueChange{Change: change, From: jsonNull, To: jsonNull}
		retainedMetadata := credential && (containsCredentialReferenceMetadata(left, change.Keys) || containsCredentialReferenceMetadata(right, change.Keys))
		if retainedMetadata || pathCrosses(left, change.Keys, payloadType, mask) || pathCrosses(right, change.Keys, payloadType, mask) {
			entry.Masked = true
		} else {
			var fromMasked, toMasked bool
			// The inline decision is made once, from both sides, like
			// pathCrosses: a payload type that changes between revisions must
			// not leave one side's blob shown.
			inline := inlineMemberAt(left, change.Keys, payloadType, mask) || inlineMemberAt(right, change.Keys, payloadType, mask)
			if change.FromKind != nil {
				entry.From, fromMasked = valueAt(left, change.Keys, mask, inline)
			}
			if change.ToKind != nil {
				entry.To, toMasked = valueAt(right, change.Keys, mask, inline)
			}
			entry.Masked = fromMasked || toMasked
			if entry.Masked {
				// A shown container is one display unit. Its other revision may
				// retype, remove or move a sensitive member; never render that
				// revision under only its own classification.
				entry.From, entry.To = jsonNull, jsonNull
			}
		}
		encoded, err := json.Marshal(entry)
		if err != nil {
			return nil, false, err
		}
		cost := len(encoded) + 1
		if used+cost > maxChangesBytes {
			return result, true, nil
		}
		used += cost
		result = append(result, entry)
	}
	return result, truncated, nil
}

// containsCredentialReferenceMetadata checks the two retained integrity members
// by their wire keys. If Reference is added, removed or retyped, the diff
// compares the whole value, so that entry must also be withheld if it holds
// either member.
func containsCredentialReferenceMetadata(root map[string]json.RawMessage, keys []string) bool {
	if len(keys) == 0 || keys[0] != "Reference" {
		return false
	}
	if len(keys) > 1 {
		return keys[1] == "Hash-SHA-256" || keys[1] == "Size"
	}
	reference, _ := decodeObject(root["Reference"])
	_, hasHash := reference["Hash-SHA-256"]
	_, hasSize := reference["Size"]
	return hasHash || hasSize
}

// pathCrosses reports whether following keys through one side's objects
// crosses a masked member. A key that side lacks is still checked by name.
func pathCrosses(root map[string]json.RawMessage, keys []string, payloadType string, mask Masking) bool {
	current := root
	types := objectTypes(root, payloadType)
	for index, key := range keys {
		raw, found := current[key]
		if !found {
			for _, rest := range keys[index:] {
				if mask.Key(rest, "") {
					return true
				}
			}
			return false
		}
		if mask.member(key, raw, types) {
			return true
		}
		if index == len(keys)-1 {
			return false
		}
		// An inline declarations member is an array of items; a path that
		// goes on below it is not that shape, and nothing under it is shown.
		if mask.inline(key, types) {
			return true
		}
		next, ok := decodeObject(raw)
		if !ok {
			return false
		}
		current, types = next, objectTypes(next, "")
	}
	return false
}

// inlineMemberAt reports whether the last of keys, followed through one side's
// objects, is an inline declarations member of the payload type that side
// gives its parent.
func inlineMemberAt(root map[string]json.RawMessage, keys []string, payloadType string, mask Masking) bool {
	current := root
	types := objectTypes(root, payloadType)
	for index, key := range keys {
		if index == len(keys)-1 {
			return mask.inline(key, types)
		}
		raw, found := current[key]
		if !found {
			return false
		}
		next, ok := decodeObject(raw)
		if !ok {
			return false
		}
		current, types = next, objectTypes(next, "")
	}
	return false
}

// valueAt follows keys through nested objects and returns the value there with
// every masked member masked. The bool reports whether any was. When inline
// is set the value is an inline declarations member: decoded and masked item
// by item.
func valueAt(root map[string]json.RawMessage, keys []string, mask Masking, inline bool) (json.RawMessage, bool) {
	current := root
	for index, key := range keys {
		raw, ok := current[key]
		if !ok {
			return jsonNull, false
		}
		if index == len(keys)-1 {
			return maskNested(raw, mask, inline)
		}
		if current, ok = decodeObject(raw); !ok {
			return jsonNull, false
		}
	}
	return jsonNull, false
}

func maskNested(raw json.RawMessage, mask Masking, inline bool) (json.RawMessage, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return jsonNull, inline
	}
	var masked bool
	if inline {
		value, masked = maskInline(value, mask, 0)
	} else {
		masked = maskValue(value, mask, 0)
	}
	if !masked && !inline {
		var compact bytes.Buffer
		if err := json.Compact(&compact, raw); err != nil {
			return jsonNull, false
		}
		return json.RawMessage(compact.Bytes()), false
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return jsonNull, true
	}
	return encoded, masked
}

// maskInline masks the value of an inline declarations member: each item is
// decoded and masked in place, one that does not decode becomes
// MaskedPlaceholder.
func maskInline(value any, mask Masking, depth int) (any, bool) {
	return auditexport.MaskInlineDeclarations(value, MaskedPlaceholder, depth, func(object map[string]any, depth int) bool {
		return maskValue(object, mask, depth)
	})
}

// maskValue masks inside a shown value. A nested object answers only to its
// own PayloadType: a profile's payload array stays visible while the PKCS #12
// payload inside it has its PayloadContent masked. depth counts inline
// declarations entered. A member that holds a protected reference is masked
// whatever its header is called: the reference stands for a sealed value.
func maskValue(value any, mask Masking, depth int) bool {
	masked := false
	switch typed := value.(type) {
	case map[string]any:
		payloadType, _ := typed[payloadTypeKey].(string)
		for key, child := range typed {
			switch {
			case mask.Key(key, auditexport.ValueKind(child)) || (payloadType != "" && mask.Path(payloadType, key)) || auditexport.ProtectedReference(child):
				typed[key] = MaskedPlaceholder
				masked = true
			case payloadType != "" && mask.Inline(payloadType, key):
				var changed bool
				typed[key], changed = maskInline(child, mask, depth)
				masked = masked || changed
			default:
				if maskValue(child, mask, depth) {
					masked = true
				}
			}
		}
	case []any:
		for _, child := range typed {
			if maskValue(child, mask, depth) {
				masked = true
			}
		}
	}
	return masked
}

// readRevisionPair loads two revisions of one operator declaration by id. It is
// the single loader behind both ReadDiff (value-free) and ReadDiffValues, so the
// two diffs cannot diverge on which revisions they read. A
// malformed id is ErrInvalid; an id that is not a revision of THIS declaration
// (another declaration's included) is ErrNotFound.
func readRevisionPair(ctx context.Context, tx pgx.Tx, declarationID, fromRevisionID, toRevisionID string) (Declaration, RevisionRef, []byte, RevisionRef, []byte, error) {
	var none Declaration
	id, err := parseDeclarationID(declarationID)
	if err != nil {
		return none, RevisionRef{}, nil, RevisionRef{}, nil, err
	}
	fromID, errFrom := parseDeclarationID(fromRevisionID)
	toID, errTo := parseDeclarationID(toRevisionID)
	if errFrom != nil || errTo != nil {
		return none, RevisionRef{}, nil, RevisionRef{}, nil, ErrInvalid
	}
	declaration, _, err := operatorDeclaration(ctx, tx, id)
	if err != nil {
		return none, RevisionRef{}, nil, RevisionRef{}, nil, err
	}
	load := func(revisionID uuid.UUID) (RevisionRef, []byte, error) {
		var ref RevisionRef
		var payload []byte
		var size int
		err := tx.QueryRow(ctx, `SELECT id::text, created_at, octet_length(payload::text),
        CASE WHEN octet_length(payload::text) <= $3 THEN payload ELSE NULL END
      FROM mdm_declaration_revisions WHERE declaration_id = $1 AND id = $2`, id, revisionID, maximumDiffPayloadBytes).Scan(&ref.ID, &ref.CreatedAt, &size, &payload)
		if errors.Is(err, pgx.ErrNoRows) {
			return RevisionRef{}, nil, ErrNotFound
		}
		if err != nil || payload == nil || size > maximumDiffPayloadBytes {
			return RevisionRef{}, nil, ErrUnavailable
		}
		ref.CreatedAt = ref.CreatedAt.UTC()
		return ref, payload, nil
	}
	from, fromPayload, err := load(fromID)
	if err != nil {
		return none, RevisionRef{}, nil, RevisionRef{}, nil, err
	}
	to, toPayload, err := load(toID)
	if err != nil {
		return none, RevisionRef{}, nil, RevisionRef{}, nil, err
	}
	return declaration, from, fromPayload, to, toPayload, nil
}

// ReadDiffValues is ReadDiff with values. It performs NO authority check: the
// caller must already hold a fresh native Owner session in this transaction
// (OwnerValueReader does), and the whole encoded ValueDiff stays within
// maxBytes.
func ReadDiffValues(ctx context.Context, tx pgx.Tx, declarationID, fromRevisionID, toRevisionID string, mask Masking, maxBytes int) (ValueDiff, error) {
	declaration, from, fromPayload, to, toPayload, err := readRevisionPair(ctx, tx, declarationID, fromRevisionID, toRevisionID)
	if err != nil {
		return ValueDiff{}, err
	}
	result := ValueDiff{Declaration: declaration, From: from, To: to, Changes: []ValueChange{}}
	envelope, err := json.Marshal(result)
	if err != nil || len(envelope) > maxBytes {
		return ValueDiff{}, ErrUnavailable
	}
	changes, truncated, err := DiffPayloadsWithValues(fromPayload, toPayload, declaration.Type, mask, maxBytes-len(envelope))
	if err != nil {
		return ValueDiff{}, ErrUnavailable
	}
	result.Changes, result.Truncated = changes, truncated
	return result, nil
}
