package baseline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

// BindingFormat versions the sealed plaintext document of one binding revision.
const BindingFormat = "brewmdm.macos-baseline.binding.v1"

// Bounds on one stored binding revision. They keep the sealed document well
// under the table's ciphertext cap and keep every read bounded.
const (
	MaxBindingValues   = 4096
	MaxBindingGrants   = 1024
	MaxBoundValueBytes = 8192
	maxBindingDocument = 512 << 10
)

// Errors never carry a bound value, identifier or path.
var (
	// ErrBindingInvalid refuses a binding that is malformed or out of bounds.
	ErrBindingInvalid = errors.New("baseline binding is invalid")
	// ErrBindingNotFound means no binding revision has that number.
	ErrBindingNotFound = errors.New("baseline binding revision was not found")
	// ErrUnavailable is any storage or custody failure.
	ErrUnavailable = errors.New("baseline store is unavailable")
	// ErrForbidden is a missing or stale owner capability.
	ErrForbidden = errors.New("baseline access is forbidden")
	// ErrRevisionNotFound means the manifest revision is not published.
	ErrRevisionNotFound = errors.New("baseline revision is not published")
	// ErrInvalidRequest refuses an unknown template or malformed revision label.
	ErrInvalidRequest = errors.New("baseline request is invalid")
	// ErrTooLarge means a produced document exceeds its response bound.
	ErrTooLarge = errors.New("baseline document exceeds its size bound")
)

// Custody is the instance DEK custody: the caller persists ciphertext
// components only, bound to the record id as AAD identity and to the dedicated
// baseline-binding purpose, so a sealed binding never opens as any other record
// class. internal/crypto.InstanceDEKManager implements it.
type Custody interface {
	SealMDMBaselineBinding(context.Context, string, []byte) (brewcrypto.SealedMDMBaselineBinding, error)
	OpenMDMBaselineBinding(context.Context, string, brewcrypto.SealedMDMBaselineBinding) ([]byte, error)
}

// SealedBinding maps exactly to the encrypted columns of one stored revision.
type SealedBinding struct {
	DEKGeneration uint32
	AADVersion    uint16
	Nonce         []byte
	Ciphertext    []byte
	Tag           []byte
}

// BindingSummary is the only projection of a stored revision that leaves the
// service: the revision number, counts and time. It carries no value.
type BindingSummary struct {
	Revision  int64     `json:"revision"`
	Values    int       `json:"values"`
	Grants    int       `json:"grants"`
	CreatedAt time.Time `json:"createdAt"`
}

// StoredBinding is a revision as the repository holds it.
type StoredBinding struct {
	ID      string
	Summary BindingSummary
	Sealed  SealedBinding
}

// bindingDocument is the plaintext sealed under custody. The revision number
// is inside the authenticated plaintext so a row's revision column cannot be
// swapped for another row's ciphertext without detection.
type bindingDocument struct {
	Format   string       `json:"format"`
	Revision int64        `json:"revision"`
	Values   []BoundValue `json:"values"`
	PPPC     []PPPCGrant  `json:"pppc"`
}

// normalizeBinding gives empty collections one representation so a stored and
// reloaded binding digests identically to the one that was saved.
func normalizeBinding(b Binding) Binding {
	out := Binding{Revision: b.Revision, Values: slices.Clone(b.Values), PPPC: slices.Clone(b.PPPC)}
	if len(out.Values) == 0 {
		out.Values = nil
	}
	if len(out.PPPC) == 0 {
		out.PPPC = nil
	}
	for i := range out.PPPC {
		if out.PPPC[i].Receiver != nil {
			receiver := *out.PPPC[i].Receiver
			out.PPPC[i].Receiver = &receiver
		}
	}
	return out
}

func boundedText(value string, maximum int) bool {
	return len(value) <= maximum && utf8.ValidString(value) && !bytes.ContainsRune([]byte(value), 0)
}

func boundedIdentity(identity CodeIdentity) bool {
	return boundedText(identity.Identifier, maxIdentifierLength) && boundedText(identity.IdentifierType, 32) && boundedText(identity.CodeRequirement, maxCodeRequirementLength)
}

// ValidateBinding checks a binding's shape and bounds before it is sealed. It
// does not judge whether the values are right for a manifest or a Mac; that is
// Evaluate's job. The returned error never names a value.
func ValidateBinding(b Binding) error {
	if len(b.Values) > MaxBindingValues || len(b.PPPC) > MaxBindingGrants {
		return ErrBindingInvalid
	}
	seen := map[[2]string]bool{}
	for _, bound := range b.Values {
		slot := [2]string{bound.Row, bound.Placeholder}
		if !keyPattern.MatchString(bound.Row) || !isPlaceholder(bound.Placeholder) || bound.Value == "" || !boundedText(bound.Value, MaxBoundValueBytes) || seen[slot] {
			return ErrBindingInvalid
		}
		seen[slot] = true
	}
	for _, grant := range b.PPPC {
		if !keyPattern.MatchString(grant.Row) || !boundedText(grant.Service, 128) || !boundedText(grant.Authorization, 64) || !boundedIdentity(grant.Identity) {
			return ErrBindingInvalid
		}
		if grant.Receiver != nil && !boundedIdentity(*grant.Receiver) {
			return ErrBindingInvalid
		}
	}
	return nil
}

func encodeBindingDocument(revision int64, b Binding) ([]byte, error) {
	b = normalizeBinding(b)
	encoded, err := json.Marshal(bindingDocument{Format: BindingFormat, Revision: revision, Values: b.Values, PPPC: b.PPPC})
	if err != nil || len(encoded) > maxBindingDocument {
		return nil, ErrBindingInvalid
	}
	return encoded, nil
}

// decodeBindingDocument reads the sealed plaintext strictly and requires its
// revision to be the row's.
func decodeBindingDocument(plaintext []byte, revision int64) (Binding, error) {
	var document bindingDocument
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil {
		return Binding{}, ErrUnavailable
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Binding{}, ErrUnavailable
	}
	if document.Format != BindingFormat || document.Revision != revision {
		return Binding{}, ErrUnavailable
	}
	binding := normalizeBinding(Binding{Revision: revision, Values: document.Values, PPPC: document.PPPC})
	if ValidateBinding(binding) != nil {
		return Binding{}, ErrUnavailable
	}
	return binding, nil
}

func sealBinding(ctx context.Context, custody Custody, id uuid.UUID, revision int64, b Binding) (SealedBinding, error) {
	plaintext, err := encodeBindingDocument(revision, b)
	if err != nil {
		return SealedBinding{}, err
	}
	defer clear(plaintext)
	sealed, err := custody.SealMDMBaselineBinding(ctx, id.String(), plaintext)
	if err != nil {
		return SealedBinding{}, ErrUnavailable
	}
	return SealedBinding{
		DEKGeneration: sealed.DEKGeneration,
		AADVersion:    sealed.AADVersion,
		Nonce:         slices.Clone(sealed.Nonce),
		Ciphertext:    slices.Clone(sealed.Ciphertext),
		Tag:           slices.Clone(sealed.Tag),
	}, nil
}

func openBinding(ctx context.Context, custody Custody, stored StoredBinding) (Binding, error) {
	plaintext, err := custody.OpenMDMBaselineBinding(ctx, stored.ID, brewcrypto.SealedMDMBaselineBinding{
		DEKGeneration: stored.Sealed.DEKGeneration,
		AADVersion:    stored.Sealed.AADVersion,
		Nonce:         stored.Sealed.Nonce,
		Ciphertext:    stored.Sealed.Ciphertext,
		Tag:           stored.Sealed.Tag,
	})
	defer clear(plaintext)
	if err != nil || len(plaintext) == 0 {
		return Binding{}, ErrUnavailable
	}
	return decodeBindingDocument(plaintext, stored.Summary.Revision)
}
