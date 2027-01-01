package builderread

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settingoverlap"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

type ProfileDiff struct {
	ProfileID string        `json:"profileId"`
	From      RevisionRef   `json:"from"`
	To        RevisionRef   `json:"to"`
	Changes   []ValueChange `json:"changes"`
	Truncated bool          `json:"truncated"`
}

// An unrecognised preference domain, encrypted payload, or binary credential
// can differ, but its keys and bytes are not safe to name in a comparison.
type profileSetting struct {
	value     json.RawMessage
	masked    bool
	canonical string
}

type profileDocument struct {
	Content   []map[string]any `plist:"PayloadContent"`
	Encrypted any              `plist:"EncryptedPayloadContent"`
}

func readProfileDocument(raw []byte) (*profileDocument, error) {
	var document profileDocument
	if plist.Unmarshal(raw, &document) != nil {
		signed, err := pkcs7.Parse(raw)
		if err != nil || plist.Unmarshal(signed.Content, &document) != nil {
			return nil, ErrUnavailable
		}
	}
	return &document, nil
}

// A single payload can be compared by type even if a profile editor
// regenerates UUIDs on export. For repeated types, allocate display numbers
// across both revisions. Neither UUIDs nor free-form labels leave this reader.
type payloadLabel struct {
	prefix string
	slot   int
}

func profileLabels(documents ...*profileDocument) [][]payloadLabel {
	repeated := map[string]bool{}
	for _, doc := range documents {
		seen := map[string]bool{}
		for _, p := range doc.Content {
			kind, _ := p["PayloadType"].(string)
			repeated[kind] = repeated[kind] || seen[kind]
			seen[kind] = true
		}
	}
	type identity struct {
		kind, uuid string
		ordinal    int
	}
	assigned := map[identity]payloadLabel{}
	labels := make([][]payloadLabel, len(documents))
	counts := map[string]int{}
	for i, doc := range documents {
		labels[i] = make([]payloadLabel, len(doc.Content))
		for j, p := range doc.Content {
			kind, _ := p["PayloadType"].(string)
			id := identity{kind: kind}
			if repeated[kind] {
				key, _ := p["PayloadUUID"].(string)
				id.uuid = strings.ToLower(key)
				if key == "" {
					id.ordinal = j + 1
				}
			}
			label, ok := assigned[id]
			if !ok {
				counts[kind]++
				label = payloadLabel{prefix: kind, slot: len(assigned) + 1}
				if counts[kind] > 1 {
					label.prefix = fmt.Sprintf("%s [%d]", kind, counts[kind])
				}
				assigned[id] = label
			}
			labels[i][j] = label
		}
	}
	return labels
}

func profileSettings(raw []byte) (map[string]profileSetting, error) {
	doc, err := readProfileDocument(raw)
	if err != nil {
		return nil, err
	}
	return doc.settings(raw, profileLabels(doc)[0])
}

func (document *profileDocument) settings(raw []byte, labels []payloadLabel) (map[string]profileSetting, error) {
	result := map[string]profileSetting{}
	if document.Encrypted != nil {
		result["Encrypted content"] = profileSetting{value: raw, masked: true}
		return result, nil
	}
	for i, payload := range document.Content {
		kind, _ := payload["PayloadType"].(string)
		prefix := labels[i].prefix
		opaque := map[string]any{}
		for key, value := range payload {
			if schema.IsProfileEnvelopeKey(key) {
				continue
			}
			if !settingoverlap.KnownProfileSetting(kind, key) {
				opaque[key] = value
				continue
			}
			data, err := json.Marshal(value)
			if err != nil {
				return nil, ErrUnavailable
			}
			_, binary := value.([]byte)
			_, nested := maskNested(data, ownerMasking, ownerMasking.Inline(kind, key))
			masked := binary || nested || ownerMasking.member(key, data, []string{kind}) || kind == "com.apple.ManagedClient.preferences"
			result[prefix+"."+key] = profileSetting{value: data, masked: masked, canonical: settingoverlap.ProfileSettingName(prefix, key)}
		}
		if len(opaque) > 0 {
			data, err := json.Marshal(opaque)
			if err != nil {
				return nil, ErrUnavailable
			}
			result[fmt.Sprintf("Other settings [%d]", labels[i].slot)] = profileSetting{value: data, masked: true}
		}
	}
	return result, nil
}

func profileChanges(left, right []byte, values bool, maxBytes int) ([]ValueChange, bool, error) {
	first, err := readProfileDocument(left)
	if err != nil {
		return nil, false, err
	}
	second, err := readProfileDocument(right)
	if err != nil {
		return nil, false, err
	}
	labels := profileLabels(first, second)
	a, err := first.settings(left, labels[0])
	if err != nil {
		return nil, false, err
	}
	b, err := second.settings(right, labels[1])
	if err != nil {
		return nil, false, err
	}
	paths := []string{}
	for path := range a {
		paths = append(paths, path)
	}
	for path := range b {
		if _, ok := a[path]; !ok {
			paths = append(paths, path)
		}
	}
	slices.Sort(paths)
	changes := []ValueChange{}
	for _, path := range paths {
		before, had := a[path]
		after, has := b[path]
		if bytes.Equal(before.value, after.value) {
			continue
		}
		change := ValueChange{Change: Change{Path: path, Keys: strings.Split(path, "."), Change: "changed"}, Masked: !values || before.masked || after.masked}
		if had {
			kind := jsonKind(before.value)
			change.FromKind = &kind
		} else {
			change.Change.Change = "added"
		}
		if has {
			kind := jsonKind(after.value)
			change.ToKind = &kind
		} else {
			change.Change.Change = "removed"
		}
		if !change.Masked {
			change.From, change.To = before.value, after.value
		}
		data, err := json.Marshal(change)
		if err != nil {
			return nil, false, err
		}
		maxBytes -= len(data) + 1
		if len(changes) >= MaximumChanges || maxBytes < 0 {
			return changes, true, nil
		}
		changes = append(changes, change)
	}
	return changes, false, nil
}

// The comparison validates the three exact stored profile ids. The recent
// history page has its own display bound and can omit retained revisions.
const exactProfileComparison = `
SELECT a.created_at, b.created_at, a.raw_profile, b.raw_profile
FROM mdm_profiles p
JOIN mdm_profiles a ON a.id=$2 AND a.profile_identifier=p.profile_identifier AND a.source='raw_upload'
JOIN mdm_profiles b ON b.id=$3 AND b.profile_identifier=p.profile_identifier AND b.source='raw_upload'
WHERE p.id=$1 AND p.source='raw_upload'`

func profileDiff(ctx context.Context, tx pgx.Tx, id, from, to string, scope Scope, values bool, maxBytes int) (ProfileDiff, error) {
	profile, profileErr := parseDeclarationID(id)
	a, fromErr := parseDeclarationID(from)
	b, toErr := parseDeclarationID(to)
	if profileErr != nil || fromErr != nil || toErr != nil {
		return ProfileDiff{}, ErrInvalid
	}
	var row pgx.Row
	if scope.Restricted {
		row = tx.QueryRow(ctx, visibleProfilesCTESQL("$4", "$5", "$6", "$7")+exactProfileComparison+`
 AND EXISTS (SELECT 1 FROM visible_profile_rows WHERE profile_id=p.id)
 AND EXISTS (SELECT 1 FROM visible_profile_rows WHERE profile_id=a.id)
 AND EXISTS (SELECT 1 FROM visible_profile_rows WHERE profile_id=b.id)`,
			profile, a, b, scope.UserID, scope.Qualified, standingMacPayloadExclusions, standingIOSPayloadExclusions)
	} else {
		row = tx.QueryRow(ctx, exactProfileComparison, profile, a, b)
	}
	result := ProfileDiff{
		ProfileID: id, Changes: []ValueChange{},
		From: RevisionRef{ID: from}, To: RevisionRef{ID: to},
	}
	var left, right []byte
	err := row.Scan(&result.From.CreatedAt, &result.To.CreatedAt, &left, &right)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProfileDiff{}, ErrNotFound
	}
	if err != nil {
		return ProfileDiff{}, ErrUnavailable
	}
	result.From.CreatedAt = result.From.CreatedAt.UTC()
	result.To.CreatedAt = result.To.CreatedAt.UTC()
	empty, _ := json.Marshal(result)
	result.Changes, result.Truncated, err = profileChanges(left, right, values, maxBytes-len(empty))
	return result, err
}

func ReadProfileDiff(ctx context.Context, tx pgx.Tx, id, from, to string, scope Scope, maxBytes int) (ProfileDiff, error) {
	return profileDiff(ctx, tx, id, from, to, scope, false, maxBytes)
}

func (reader *OwnerValueReader) ReadProfileDiffValues(ctx context.Context, session auth.Session, id, from, to string, maxBytes int) (ProfileDiff, error) {
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil || session.SelectedGrant != nil {
		return ProfileDiff{}, ErrForbidden
	}
	profile, e1 := parseDeclarationID(id)
	a, e2 := parseDeclarationID(from)
	b, e3 := parseDeclarationID(to)
	if e1 != nil || e2 != nil || e3 != nil || profile == uuid.Nil {
		return ProfileDiff{}, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var result ProfileDiff
	err = store.WithTx(ctx, reader.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if session.AgentGrant != nil {
			if auth.RequireAgentGrant(ctx, tx, session, "", true) != nil {
				return ErrForbidden
			}
		} else if auth.RequireFreshNativeAdministrativeSession(ctx, tx, actor, sid, now) != nil {
			return ErrForbidden
		}
		result, err = profileDiff(ctx, tx, id, from, to, Scope{}, true, maxBytes)
		if err != nil {
			return err
		}
		entry, err := audit.NewProfileRevisionValuesRead(actor, profile, a, b)
		if err != nil || reader.audit.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		if session.AgentGrant != nil && auth.RequireAgentGrant(ctx, tx, session, "", true) != nil {
			return ErrForbidden
		}
		return nil
	})
	if err != nil {
		return ProfileDiff{}, err
	}
	return result, nil
}
