// Package versionlock defines the visibility-only formula version-lock contract.
//
// It deliberately owns no installation or admission decision. The assignment
// is signed desired-state evidence, so that inventory can be compared with a
// frozen manifest. Version locks report drift; they do not block an install.
package versionlock

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	protocolversionlock "github.com/m7kni/brewmdm-protocol/go/versionlock"
)

const (
	ManifestSchemaID       = "urn:brewmdm:version-lock-manifest:v1"
	AssignmentSchemaID     = "urn:brewmdm:protocol:version-lock-assignment:v1"
	ReceiptSchemaID        = "urn:brewmdm:version-lock-receipt:v1"
	VisibilityCapabilityV1 = "version-locking-visibility/v1"
	AdvisoryDesiredState   = "advisory-desired-state"
)

var ErrInvalidContract = errors.New("version lock contract is invalid")

// Manifest is a canonical, immutable formula closure. It intentionally has no
// artifact-closure reference or bottle content field: those belong only to the
// later enforcement revision.
type Manifest struct {
	SchemaID             string     `json:"schemaId"`
	SchemaVersion        uint64     `json:"schemaVersion"`
	ManifestID           string     `json:"manifestId"`
	CreatedAt            string     `json:"createdAt"`
	GeneratorVersion     string     `json:"generatorVersion"`
	BrewfileSourceDigest string     `json:"brewfileSourceDigest"`
	Snapshot             Snapshot   `json:"snapshot"`
	Platforms            []Platform `json:"platforms"`
	Formulae             []Formula  `json:"formulae"`
}

// DecodeApplicationReceiptV1 keeps receipt decoding at the protocol boundary:
// it rejects unknown fields, non-canonical unsigned integers and every
// signature envelope other than the frozen P-256 P1363 form.
func DecodeApplicationReceiptV1(raw []byte) (protocolversionlock.ApplicationReceiptV1, error) {
	value, err := protocolversionlock.DecodeApplicationReceiptV1(raw)
	if err != nil {
		return protocolversionlock.ApplicationReceiptV1{}, ErrInvalidContract
	}
	return value, nil
}

func VerifyApplicationReceiptV1(value protocolversionlock.ApplicationReceiptV1, publicKey []byte) error {
	if err := protocolversionlock.VerifyApplicationReceiptV1(value, publicKey); err != nil {
		return ErrInvalidContract
	}
	return nil
}

type Snapshot struct {
	ID        string `json:"id"`
	TapCommit string `json:"tapCommit"`
}

type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}

type Formula struct {
	Identity     string   `json:"identity"`
	Version      string   `json:"version"`
	Revision     uint64   `json:"revision"`
	Dependencies []string `json:"dependencies"`
	Bottles      []Bottle `json:"bottles"`
}

// Bottle holds coordinates and its upstream digest, never bottle bytes or a
// verified artifact closure.
type Bottle struct {
	OS             string `json:"os"`
	Architecture   string `json:"architecture"`
	Tag            string `json:"tag"`
	UpstreamSHA256 string `json:"upstreamSha256"`
}

type Assignment struct {
	SchemaID                   string `json:"schemaId"`
	SchemaVersion              uint64 `json:"schemaVersion"`
	Semantic                   string `json:"semantic"`
	RequiredConsumerCapability string `json:"requiredConsumerCapability"`
	EffectiveRevision          uint64 `json:"effectiveRevision"`
	ManifestDigest             string `json:"manifestDigest"`
	SnapshotID                 string `json:"snapshotId"`
	IssuedAt                   string `json:"issuedAt"`
}

type SignedAssignment struct {
	Assignment Assignment `json:"assignment"`
	Algorithm  string     `json:"algorithm"`
	KeyID      string     `json:"keyId"`
	Signature  string     `json:"signature"`
}

type Receipt struct {
	SchemaID          string `json:"schemaId"`
	SchemaVersion     uint64 `json:"schemaVersion"`
	ReceiptID         string `json:"receiptId"`
	EffectiveRevision uint64 `json:"effectiveRevision"`
	ManifestDigest    string `json:"manifestDigest"`
	Outcome           string `json:"outcome"`
	OccurredAt        string `json:"occurredAt"`
}

// DecodeManifest refuses unknown fields so an accidental future enforcement
// field cannot be silently treated as visibility data by this revision.
func DecodeManifest(raw []byte) (Manifest, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value Manifest
	if err := decoder.Decode(&value); err != nil || decoder.More() || validateManifest(value) != nil {
		return Manifest{}, ErrInvalidContract
	}
	return value, nil
}

func DecodeSignedAssignment(raw []byte) (SignedAssignment, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value SignedAssignment
	if err := decoder.Decode(&value); err != nil || decoder.More() || validateAssignment(value.Assignment) != nil || value.Algorithm != "ed25519" || value.KeyID == "" || value.Signature == "" {
		return SignedAssignment{}, ErrInvalidContract
	}
	return value, nil
}

// CanonicalManifest returns the closed canonical JSON and its SHA-256 digest.
func CanonicalManifest(input Manifest) ([]byte, string, error) {
	if err := validateManifest(input); err != nil {
		return nil, "", err
	}
	value := input
	value.Platforms = append([]Platform(nil), input.Platforms...)
	sort.Slice(value.Platforms, func(i, j int) bool {
		return platformKey(value.Platforms[i].OS, value.Platforms[i].Architecture) < platformKey(value.Platforms[j].OS, value.Platforms[j].Architecture)
	})
	value.Formulae = append([]Formula(nil), input.Formulae...)
	for i := range value.Formulae {
		value.Formulae[i].Dependencies = append([]string(nil), value.Formulae[i].Dependencies...)
		sort.Strings(value.Formulae[i].Dependencies)
		value.Formulae[i].Bottles = append([]Bottle(nil), value.Formulae[i].Bottles...)
		sort.Slice(value.Formulae[i].Bottles, func(a, b int) bool {
			return platformKey(value.Formulae[i].Bottles[a].OS, value.Formulae[i].Bottles[a].Architecture) < platformKey(value.Formulae[i].Bottles[b].OS, value.Formulae[i].Bottles[b].Architecture)
		})
	}
	sort.Slice(value.Formulae, func(i, j int) bool { return value.Formulae[i].Identity < value.Formulae[j].Identity })
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, "", ErrInvalidContract
	}
	digest := sha256.Sum256(raw)
	return raw, hex.EncodeToString(digest[:]), nil
}

func validateManifest(value Manifest) error {
	if value.SchemaID != ManifestSchemaID || value.SchemaVersion != 1 || !validUUID(value.ManifestID) || !validTime(value.CreatedAt) || value.GeneratorVersion == "" || !digest(value.BrewfileSourceDigest) || value.Snapshot.ID == "" || value.Snapshot.TapCommit == "" || len(value.Platforms) == 0 || len(value.Formulae) == 0 {
		return ErrInvalidContract
	}
	platforms := map[string]bool{}
	for _, platform := range value.Platforms {
		key := platformKey(platform.OS, platform.Architecture)
		if platform.OS != "macos" || (platform.Architecture != "arm64" && platform.Architecture != "x86_64") || platforms[key] {
			return ErrInvalidContract
		}
		platforms[key] = true
	}
	formulae := map[string]bool{}
	for _, formula := range value.Formulae {
		if !identity(formula.Identity) || formula.Version == "" || formulae[formula.Identity] || len(formula.Bottles) != len(platforms) {
			return ErrInvalidContract
		}
		formulae[formula.Identity] = true
		deps := map[string]bool{}
		for _, dependency := range formula.Dependencies {
			if !identity(dependency) || dependency == formula.Identity || deps[dependency] {
				return ErrInvalidContract
			}
			deps[dependency] = true
		}
		bottles := map[string]bool{}
		for _, bottle := range formula.Bottles {
			key := platformKey(bottle.OS, bottle.Architecture)
			if !platforms[key] || bottles[key] || bottle.Tag == "" || !digest(bottle.UpstreamSHA256) {
				return ErrInvalidContract
			}
			bottles[key] = true
		}
	}
	for _, formula := range value.Formulae {
		for _, dependency := range formula.Dependencies {
			if !formulae[dependency] {
				return ErrInvalidContract
			}
		}
	}
	return nil
}

func SignAssignment(value Assignment, keyID string, private ed25519.PrivateKey) (SignedAssignment, error) {
	if err := validateAssignment(value); err != nil || keyID == "" || len(private) != ed25519.PrivateKeySize {
		return SignedAssignment{}, ErrInvalidContract
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return SignedAssignment{}, ErrInvalidContract
	}
	return SignedAssignment{Assignment: value, Algorithm: "ed25519", KeyID: keyID, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, raw))}, nil
}

func VerifyAssignment(value SignedAssignment, public ed25519.PublicKey) error {
	if err := validateAssignment(value.Assignment); err != nil || value.Algorithm != "ed25519" || value.KeyID == "" || len(public) != ed25519.PublicKeySize {
		return ErrInvalidContract
	}
	signature, err := base64.RawURLEncoding.DecodeString(value.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ErrInvalidContract
	}
	raw, err := json.Marshal(value.Assignment)
	if err != nil || !ed25519.Verify(public, raw, signature) {
		return ErrInvalidContract
	}
	return nil
}

// RefuseUnsupportedConsumer is intentionally a refusal predicate, not an
// installer decision. New consumers must report refusal rather than apply the
// old presence-only portion of effective policy.
func RefuseUnsupportedConsumer(value Assignment, capabilities []string) bool {
	if validateAssignment(value) != nil {
		return true
	}
	for _, capability := range capabilities {
		if capability == value.RequiredConsumerCapability {
			return false
		}
	}
	return true
}

func ValidateReceipt(value Receipt) error {
	if value.SchemaID != ReceiptSchemaID || value.SchemaVersion != 1 || !validUUID(value.ReceiptID) || value.EffectiveRevision == 0 || value.EffectiveRevision > math.MaxInt64 || !digest(value.ManifestDigest) || !validTime(value.OccurredAt) || (value.Outcome != "applied" && value.Outcome != "refused" && value.Outcome != "failed") {
		return ErrInvalidContract
	}
	return nil
}

func validateAssignment(value Assignment) error {
	if value.SchemaID != AssignmentSchemaID || value.SchemaVersion != 1 || value.Semantic != AdvisoryDesiredState || value.RequiredConsumerCapability != VisibilityCapabilityV1 || value.EffectiveRevision == 0 || value.EffectiveRevision > math.MaxInt64 || !digest(value.ManifestDigest) || value.SnapshotID == "" || !validTime(value.IssuedAt) {
		return ErrInvalidContract
	}
	return nil
}
func validUUID(value string) bool { return canonicalid.Valid(value) }
func validTime(value string) bool { _, err := time.Parse(time.RFC3339, value); return err == nil }
func digest(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}
func identity(value string) bool {
	return value != "" && strings.TrimSpace(value) == value && !strings.Contains(value, " ")
}
func platformKey(os, architecture string) string { return os + "/" + architecture }
