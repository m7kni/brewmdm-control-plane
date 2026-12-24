package versionlock

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocolversionlock "github.com/m7kni/brewmdm-protocol/go/versionlock"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrUnavailable  = errors.New("version lock service is unavailable")
	ErrNotFound     = errors.New("version lock not found")
	ErrConflict     = errors.New("version lock immutable value conflicts")
	ErrUnauthorized = errors.New("version lock receipt authority refused")
)

// Service persists visibility facts only. It deliberately has no method that
// authorizes, defers, installs, upgrades, or otherwise enforces a manifest.
type Service struct{ pool *pgxpool.Pool }

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

type GenerateInput struct {
	BrewfileID, ActorID string
	Manifest            Manifest
}
type ManifestRecord struct {
	Manifest  Manifest
	Digest    string
	Canonical []byte
}

type ReceiptResult struct {
	Status     string
	ReceivedAt time.Time
}

// AcceptApplicationReceipt records one fully signed protocol receipt. The
// bearer session is intentionally only an input: all authority is resolved
// again under row locks in this transaction before the receipt can persist.
func (s *Service) AcceptApplicationReceipt(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (ReceiptResult, error) {
	if s == nil || s.pool == nil || ctx == nil || len(token) != sha256.Size {
		return ReceiptResult{}, ErrUnavailable
	}
	receipt, err := DecodeApplicationReceiptV1(raw)
	if err != nil {
		return ReceiptResult{}, ErrInvalidContract
	}
	receiptID, err := parseID(receipt.ReceiptID)
	if err != nil {
		return ReceiptResult{}, ErrInvalidContract
	}
	instanceID, _ := parseID(receipt.InstanceID)
	endpointID, _ := parseID(receipt.DeviceID)
	keyID, _ := parseID(receipt.DeviceKeyID)
	manifestDigest, _ := hex.DecodeString(receipt.ManifestDigest)
	fingerprint, err := base64.RawURLEncoding.DecodeString(receipt.DeviceKeyFingerprint)
	if err != nil || len(fingerprint) != sha256.Size || receipt.EffectiveRevision > math.MaxInt64 || receipt.DeviceAuthorityVersion > math.MaxInt64 {
		return ReceiptResult{}, ErrInvalidContract
	}
	revision := int64(receipt.EffectiveRevision) // #nosec G115 -- bounded above by MaxInt64.
	occurredAt, err := time.Parse(time.RFC3339Nano, receipt.OccurredAt)
	if err != nil {
		return ReceiptResult{}, ErrInvalidContract
	}
	result := ReceiptResult{}
	var refused error
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var authority struct {
			instance, endpoint, key uuid.UUID
			publicKey, fingerprint  []byte
			authorityVersion        int64
		}
		locked, queryErr := deviceauthority.ResolveActiveSession(ctx, tx, token)
		if errors.Is(queryErr, deviceauthority.ErrUnauthorized) {
			return ErrUnauthorized
		}
		if queryErr != nil {
			return ErrUnavailable
		}
		authority.endpoint, queryErr = canonicalid.Read(locked.DeviceID)
		if queryErr == nil {
			authority.key, queryErr = canonicalid.Read(locked.KeyID)
		}
		if queryErr != nil {
			return ErrUnavailable
		}
		queryErr = tx.QueryRow(ctx, `SELECT instance_record.instance_id,key_record.public_key,key_record.key_fingerprint,endpoint_record.authority_version
			FROM managed_endpoints AS endpoint_record
			JOIN device_keys AS key_record ON key_record.id=$2 AND key_record.device_id=endpoint_record.id
			JOIN brewmdm_instance_identity AS instance_record ON instance_record.singleton
			WHERE endpoint_record.id=$1`, authority.endpoint, authority.key).Scan(&authority.instance, &authority.publicKey, &authority.fingerprint, &authority.authorityVersion)
		if queryErr != nil || authority.authorityVersion <= 0 {
			return ErrUnavailable
		}
		if authority.instance != instanceID || authority.endpoint != endpointID || authority.key != keyID || !bytes.Equal(authority.fingerprint, fingerprint) || uint64(authority.authorityVersion) != receipt.DeviceAuthorityVersion {
			return ErrUnauthorized
		}
		if err := VerifyApplicationReceiptV1(receipt, authority.publicKey); err != nil {
			return ErrInvalidContract
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1::text))`, receiptID); err != nil {
			return ErrUnavailable
		}
		if err := requireProjectedPair(ctx, tx, locked, authority.endpoint, revision); err != nil {
			return err
		}
		var existing struct {
			instance, endpoint, key    uuid.UUID
			fingerprint                []byte
			authorityVersion, revision int64
			manifest                   []byte
			outcome, occurredWire      string
			reason                     *string
			received                   time.Time
			raw, publicKey             []byte
		}
		queryErr = tx.QueryRow(ctx, `SELECT receipt.instance_id,receipt.endpoint_id,receipt.device_key_id,receipt.device_key_fingerprint,receipt.device_authority_version,receipt.effective_revision,receipt.manifest_digest,receipt.outcome,receipt.reason,receipt.occurred_at_wire,receipt.received_at,receipt.signed_receipt,key_record.public_key
			FROM version_lock_signed_application_receipts AS receipt
			JOIN device_keys AS key_record ON key_record.device_id=receipt.endpoint_id AND key_record.id=receipt.device_key_id
			WHERE receipt.receipt_id=$1`, receiptID).Scan(&existing.instance, &existing.endpoint, &existing.key, &existing.fingerprint, &existing.authorityVersion, &existing.revision, &existing.manifest, &existing.outcome, &existing.reason, &existing.occurredWire, &existing.received, &existing.raw, &existing.publicKey)
		if queryErr == nil {
			stored, decodeErr := DecodeApplicationReceiptV1(existing.raw)
			if decodeErr != nil || VerifyApplicationReceiptV1(stored, existing.publicKey) != nil || !receiptProjectionMatches(stored, existing) {
				return ErrUnavailable
			}
			incomingSigned, incomingErr := protocolversionlock.BuildApplicationReceiptSignedBytesV1(receipt)
			storedSigned, storedErr := protocolversionlock.BuildApplicationReceiptSignedBytesV1(stored)
			if incomingErr != nil || storedErr != nil || !bytes.Equal(incomingSigned, storedSigned) {
				refused = ErrConflict
				return nil
			}
			result = ReceiptResult{Status: "replayed", ReceivedAt: existing.received}
			return nil
		}
		if !errors.Is(queryErr, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		var assigned []byte
		queryErr = tx.QueryRow(ctx, `SELECT manifest_digest FROM version_lock_assignments WHERE endpoint_id=$1 AND effective_revision=$2`, authority.endpoint, revision).Scan(&assigned)
		if errors.Is(queryErr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if queryErr != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(assigned, manifestDigest) {
			return ErrConflict
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		_, err = tx.Exec(ctx, `INSERT INTO version_lock_signed_application_receipts(receipt_id,instance_id,endpoint_id,device_key_id,device_key_fingerprint,device_authority_version,effective_revision,manifest_digest,outcome,reason,occurred_at_wire,occurred_at,received_at,signed_receipt)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, receiptID, authority.instance, authority.endpoint, authority.key, authority.fingerprint, authority.authorityVersion, revision, manifestDigest, string(receipt.Outcome), receipt.Reason, receipt.OccurredAt, occurredAt.UTC(), now, raw)
		if err != nil {
			return ErrUnavailable
		}
		result = ReceiptResult{Status: "committed", ReceivedAt: now}
		return nil
	})
	if err == nil && refused != nil {
		return ReceiptResult{}, refused
	}
	return result, err
}

func receiptProjectionMatches(value protocolversionlock.ApplicationReceiptV1, stored struct {
	instance, endpoint, key    uuid.UUID
	fingerprint                []byte
	authorityVersion, revision int64
	manifest                   []byte
	outcome, occurredWire      string
	reason                     *string
	received                   time.Time
	raw, publicKey             []byte
}) bool {
	fingerprint, err := base64.RawURLEncoding.DecodeString(value.DeviceKeyFingerprint)
	manifest, digestErr := hex.DecodeString(value.ManifestDigest)
	return err == nil && digestErr == nil && value.InstanceID == stored.instance.String() && value.DeviceID == stored.endpoint.String() && value.DeviceKeyID == stored.key.String() && bytes.Equal(fingerprint, stored.fingerprint) && positiveInt64MatchesUint64(stored.authorityVersion, value.DeviceAuthorityVersion) && positiveInt64MatchesUint64(stored.revision, value.EffectiveRevision) && bytes.Equal(manifest, stored.manifest) && string(value.Outcome) == stored.outcome && equalReason(value.Reason, stored.reason) && value.OccurredAt == stored.occurredWire
}

func positiveInt64MatchesUint64(stored int64, value uint64) bool {
	return stored > 0 && value <= math.MaxInt64 && stored == int64(value) // #nosec G115 -- the comparison bounds value first.
}

func equalReason(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Service) Generate(ctx context.Context, input GenerateInput) (ManifestRecord, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return ManifestRecord{}, ErrUnavailable
	}
	brewfileID, err := parseID(input.BrewfileID)
	if err != nil {
		return ManifestRecord{}, ErrInvalidContract
	}
	actorID, err := parseID(input.ActorID)
	if err != nil {
		return ManifestRecord{}, ErrInvalidContract
	}
	manifestID, err := parseID(input.Manifest.ManifestID)
	if err != nil {
		return ManifestRecord{}, ErrInvalidContract
	}
	canonical, digest, err := CanonicalManifest(input.Manifest)
	if err != nil {
		return ManifestRecord{}, err
	}
	digestBytes, _ := hex.DecodeString(digest)
	sourceDigest, _ := hex.DecodeString(input.Manifest.BrewfileSourceDigest)
	created, _ := time.Parse(time.RFC3339, input.Manifest.CreatedAt)
	record := ManifestRecord{Manifest: input.Manifest, Digest: digest, Canonical: append([]byte(nil), canonical...)}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var actual []byte
		if err := tx.QueryRow(ctx, `SELECT source_digest FROM brewfiles WHERE id=$1 FOR SHARE`, brewfileID).Scan(&actual); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(actual, sourceDigest) {
			return ErrInvalidContract
		}
		tag, err := tx.Exec(ctx, `INSERT INTO version_lock_manifests(manifest_id,brewfile_id,source_digest,snapshot_id,manifest_digest,canonical_document,created_by_user_id,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, manifestID, brewfileID, sourceDigest, input.Manifest.Snapshot.ID, digestBytes, canonical, actorID, created.UTC())
		if err != nil {
			return ErrUnavailable
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		var existingID uuid.UUID
		var existing []byte
		if queryErr := tx.QueryRow(ctx, `SELECT manifest_id,canonical_document FROM version_lock_manifests WHERE manifest_digest=$1`, digestBytes).Scan(&existingID, &existing); queryErr != nil {
			return ErrUnavailable
		}
		if existingID == manifestID && bytes.Equal(existing, canonical) {
			return nil
		}
		return ErrConflict
	})
	if err != nil {
		return ManifestRecord{}, err
	}
	return record, nil
}

func (s *Service) Assign(ctx context.Context, endpointID string, value SignedAssignment) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrUnavailable
	}
	endpoint, err := parseID(endpointID)
	if err != nil {
		return ErrInvalidContract
	}
	if validateAssignment(value.Assignment) != nil || value.Algorithm != "ed25519" || value.KeyID == "" || value.Signature == "" {
		return ErrInvalidContract
	}
	revision := int64(value.Assignment.EffectiveRevision) // #nosec G115 -- validateAssignment rejects revisions above MaxInt64.
	digest, _ := hex.DecodeString(value.Assignment.ManifestDigest)
	raw, err := json.Marshal(value)
	if err != nil {
		return ErrInvalidContract
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var snapshot string
		if err := tx.QueryRow(ctx, `SELECT snapshot_id FROM version_lock_manifests WHERE manifest_digest=$1`, digest).Scan(&snapshot); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if snapshot != value.Assignment.SnapshotID {
			return ErrInvalidContract
		}
		tag, err := tx.Exec(ctx, `INSERT INTO version_lock_assignments(endpoint_id,effective_revision,manifest_digest,snapshot_id,signed_assignment,assigned_at) VALUES($1,$2,$3,$4,$5,clock_timestamp()) ON CONFLICT DO NOTHING`, endpoint, revision, digest, snapshot, raw)
		if err != nil {
			return ErrUnavailable
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		var existing []byte
		if queryErr := tx.QueryRow(ctx, `SELECT signed_assignment FROM version_lock_assignments WHERE endpoint_id=$1 AND effective_revision=$2`, endpoint, revision).Scan(&existing); queryErr != nil {
			return ErrUnavailable
		}
		if bytes.Equal(existing, raw) {
			return nil
		}
		return ErrConflict
	})
}

func (s *Service) RecordReceipt(ctx context.Context, endpointID string, receipt Receipt) error {
	if s == nil || s.pool == nil || ctx == nil {
		return ErrUnavailable
	}
	endpoint, err := parseID(endpointID)
	if err != nil {
		return ErrInvalidContract
	}
	if err := ValidateReceipt(receipt); err != nil {
		return err
	}
	revision := int64(receipt.EffectiveRevision) // #nosec G115 -- ValidateReceipt rejects revisions above MaxInt64.
	receiptID, _ := parseID(receipt.ReceiptID)
	digest, _ := hex.DecodeString(receipt.ManifestDigest)
	occurred, _ := time.Parse(time.RFC3339, receipt.OccurredAt)
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var assigned []byte
		if err := tx.QueryRow(ctx, `SELECT manifest_digest FROM version_lock_assignments WHERE endpoint_id=$1 AND effective_revision=$2`, endpoint, revision).Scan(&assigned); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(assigned, digest) {
			return ErrInvalidContract
		}
		tag, err := tx.Exec(ctx, `INSERT INTO version_lock_application_receipts(receipt_id,endpoint_id,effective_revision,manifest_digest,outcome,occurred_at,received_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()) ON CONFLICT DO NOTHING`, receiptID, endpoint, revision, digest, receipt.Outcome, occurred.UTC())
		if err != nil {
			return ErrUnavailable
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		var existing struct {
			endpoint uuid.UUID
			revision int64
			manifest []byte
			outcome  string
			occurred time.Time
		}
		if queryErr := tx.QueryRow(ctx, `SELECT endpoint_id,effective_revision,manifest_digest,outcome,occurred_at FROM version_lock_application_receipts WHERE receipt_id=$1`, receiptID).Scan(&existing.endpoint, &existing.revision, &existing.manifest, &existing.outcome, &existing.occurred); queryErr != nil {
			return ErrUnavailable
		}
		if existing.endpoint == endpoint && existing.revision == revision && bytes.Equal(existing.manifest, digest) && existing.outcome == receipt.Outcome && existing.occurred.Equal(occurred.UTC()) {
			return nil
		}
		return ErrConflict
	})
}

// LoadManifest retrieves only the canonical visibility document. It cannot
// retrieve any bottle bytes because the schema never accepts them.
func (s *Service) LoadManifest(ctx context.Context, manifestDigest string) (ManifestRecord, error) {
	if s == nil || s.pool == nil || ctx == nil || !digest(manifestDigest) {
		return ManifestRecord{}, ErrInvalidContract
	}
	digestBytes, _ := hex.DecodeString(manifestDigest)
	var raw []byte
	if err := s.pool.QueryRow(ctx, `SELECT canonical_document FROM version_lock_manifests WHERE manifest_digest=$1`, digestBytes).Scan(&raw); errors.Is(err, pgx.ErrNoRows) {
		return ManifestRecord{}, ErrNotFound
	} else if err != nil {
		return ManifestRecord{}, ErrUnavailable
	}
	manifest, err := DecodeManifest(raw)
	if err != nil {
		return ManifestRecord{}, ErrUnavailable
	}
	canonical, actual, err := CanonicalManifest(manifest)
	if err != nil || actual != manifestDigest || !bytes.Equal(canonical, raw) {
		return ManifestRecord{}, ErrUnavailable
	}
	return ManifestRecord{Manifest: manifest, Digest: actual, Canonical: canonical}, nil
}

func parseID(value string) (uuid.UUID, error) { return canonicalid.ParseOr(value, ErrInvalidContract) }
