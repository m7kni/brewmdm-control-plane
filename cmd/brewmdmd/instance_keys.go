package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

const (
	dataKeyDomain   = "data-encryption"
	lookupKeyDomain = "enrollment-lookup"
	mailKeyDomain   = "mail-quota"
)

var errInstanceKeyPreflight = errors.New("instance key preflight is unavailable")
var errUnverifiedInstanceKey = errors.New("the configured key could not be verified against this database")
var errRecoveryKeysMissing = errors.New("recovery check requires recorded instance keys")

type instanceKeyCheckMode uint8

const (
	inspectInstanceKeys instanceKeyCheckMode = iota
	recordInstanceKeys
	requireInstanceKeys
)

type instanceKey struct {
	domain, setting string
	version         uint32
	material        []byte
	previous        bool
}

func instanceKeys(process config.Config, mailQuota config.MailQuotaKey) []instanceKey {
	keys := []instanceKey{{dataKeyDomain, "BREWMDM_DEK_WRAPPING_KEY", process.DEKWrappingKeyVersion, process.DEKWrappingKey(), false}}
	if version, material, ok := process.PreviousDEKWrappingKey(); ok {
		keys = append(keys, instanceKey{dataKeyDomain, "BREWMDM_DEK_PREVIOUS_WRAPPING_KEY", version, material, true})
	}
	if process.PreauthorizedEnrollmentConfigured() {
		keys = append(keys, instanceKey{lookupKeyDomain, "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY", uint32(process.PreauthorizedEnrollmentLookupKeyVersion), process.PreauthorizedEnrollmentLookupKey(), false})
		if version := process.PreauthorizedEnrollmentPreviousLookupKeyVersion; version != 0 {
			keys = append(keys, instanceKey{lookupKeyDomain, "BREWMDM_PREAUTHORIZED_ENROLLMENT_PREVIOUS_LOOKUP_KEY", uint32(version), process.PreauthorizedEnrollmentPreviousLookupKey(), true})
		}
	}
	if material := mailQuota.Material(); len(material) != 0 {
		keys = append(keys, instanceKey{mailKeyDomain, config.MailQuotaKeyKey, mailQuota.Version, material, false})
	}
	return keys
}

func (key instanceKey) check(instance uuid.UUID) []byte {
	mac := hmac.New(sha256.New, key.material)
	_, _ = mac.Write([]byte("brewmdm.instance-key-check/v1\x00"))
	_, _ = mac.Write(instance[:])
	var version [4]byte
	binary.BigEndian.PutUint32(version[:], key.version)
	_, _ = mac.Write(version[:])
	_, _ = mac.Write([]byte(key.domain))
	return mac.Sum(nil)
}

// commandMailQuotaKey is the mail quota key a subcommand checks beside the
// other instance keys, when one is configured.
func commandMailQuotaKey() (config.MailQuotaKey, error) {
	return config.LoadOptionalMailQuotaKey(os.LookupEnv)
}

func preflightCommandWrite(ctx context.Context, pool *pgxpool.Pool, process config.Config) error {
	mail, err := commandMailQuotaKey()
	if err != nil {
		return err
	}
	return preflightInstanceKeys(ctx, pool, process, mail, true)
}

// preflightInstanceKeys checks the connection the caller will actually use.
// Before schema preparation it is read-only. Once the schema is present, a
// writer establishes eligible new anchors in one transaction. An insert race
// must re-read the winner and compare before its own transaction can commit.
func preflightInstanceKeys(ctx context.Context, pool *pgxpool.Pool, process config.Config, mailQuota config.MailQuotaKey, record bool) error {
	ctx, cancel := context.WithTimeout(ctx, process.MigrationApplyTimeout)
	defer cancel()
	access, mode := pgx.ReadOnly, inspectInstanceKeys
	if record {
		access, mode = pgx.ReadWrite, recordInstanceKeys
	}
	return pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{AccessMode: access, IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		return checkInstanceKeys(ctx, tx, process, mailQuota, mode)
	})
}

func checkInstanceKeys(ctx context.Context, tx pgx.Tx, process config.Config, mailQuota config.MailQuotaKey, mode instanceKeyCheckMode) error {
	keys := instanceKeys(process, mailQuota)
	defer func() {
		for _, key := range keys {
			clear(key.material)
		}
	}()
	var hasIdentity, hasChecks, hasEnvelope bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('public.brewmdm_instance_identity') IS NOT NULL,
 to_regclass('public.instance_key_checks') IS NOT NULL,
 to_regclass('public.instance_dek_envelopes') IS NOT NULL`).Scan(&hasIdentity, &hasChecks, &hasEnvelope); err != nil {
		return errInstanceKeyPreflight
	}
	if !hasIdentity {
		if hasChecks || hasEnvelope || mode != inspectInstanceKeys {
			return errInstanceKeyPreflight
		}
		return nil // Schema preparation is the only caller permitted to begin empty.
	}
	var instance uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT instance_id FROM public.brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil || instance == uuid.Nil {
		return errInstanceKeyPreflight
	}
	var envelopeKeyVersion uint32
	if hasEnvelope {
		var err error
		envelopeKeyVersion, err = verifyInstanceEnvelope(ctx, tx, instance, process)
		if err != nil {
			return err
		}
	}
	if mode == requireInstanceKeys && envelopeKeyVersion == 0 {
		return errRecoveryKeysMissing
	}
	anchors := make(map[string]map[uint32][]byte)
	if hasChecks {
		if mode == recordInstanceKeys {
			// Serialize competing first writers on this database only. No
			// lock or external witness survives a process stop or restore.
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.instance-key-check/v1', 0))`); err != nil {
				return errInstanceKeyPreflight
			}
		}
		rows, err := tx.Query(ctx, `SELECT domain, key_version, check_value FROM public.instance_key_checks`)
		if err != nil {
			return errInstanceKeyPreflight
		}
		defer rows.Close()
		for rows.Next() {
			var domain string
			var version int32
			var value []byte
			if err := rows.Scan(&domain, &version, &value); err != nil {
				return errInstanceKeyPreflight
			}
			if anchors[domain] == nil {
				anchors[domain] = make(map[uint32][]byte)
			}
			if version <= 0 || len(value) != sha256.Size {
				return errInstanceKeyPreflight
			}
			anchors[domain][uint32(version)] = value
		}
		if rows.Err() != nil {
			return errInstanceKeyPreflight
		}
	}
	if mode == recordInstanceKeys && !hasChecks {
		mode = inspectInstanceKeys
	}
	return matchInstanceKeys(ctx, tx, instance, keys, anchors, envelopeKeyVersion, mode)
}

func matchInstanceKeys(ctx context.Context, tx pgx.Tx, instance uuid.UUID, keys []instanceKey, anchors map[string]map[uint32][]byte, envelopeKeyVersion uint32, mode instanceKeyCheckMode) error {
	verified := make(map[string]bool)
	for _, key := range keys {
		if stored, ok := anchors[key.domain][key.version]; ok {
			if !hmac.Equal(stored, key.check(instance)) {
				return key.refusal()
			}
			verified[key.domain] = true
		} else if key.domain == dataKeyDomain && key.version == envelopeKeyVersion {
			// Authentication proves custody even if rewrap committed before
			// a preflight could record this version's check.
			verified[dataKeyDomain] = true
		}
	}
	// The optional lookup feature can be off. Writers must still supply the
	// mail quota key after its check has been established.
	if len(anchors[mailKeyDomain]) != 0 && !verified[mailKeyDomain] {
		return config.StoredKeyMismatch(config.MailQuotaKeyKey, errUnverifiedInstanceKey)
	}
	if mode == requireInstanceKeys && len(anchors[lookupKeyDomain]) != 0 && !verified[lookupKeyDomain] {
		return config.StoredKeyMismatch("BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY", errUnverifiedInstanceKey)
	}
	var pending []instanceKey
	for _, key := range keys {
		if _, ok := anchors[key.domain][key.version]; ok {
			continue
		}
		if mode == requireInstanceKeys {
			return errRecoveryKeysMissing
		}
		if key.domain == dataKeyDomain && key.version == envelopeKeyVersion {
			// An exact version authenticated the envelope, even if no check
			// exists for it yet. A conflicting check was refused above.
			pending = append(pending, key)
			continue
		}
		if len(anchors[key.domain]) != 0 && (key.previous || !verified[key.domain]) {
			return key.refusal()
		}
		if key.previous {
			continue
		}
		if key.domain == dataKeyDomain && envelopeKeyVersion != 0 {
			// This key is only a rotation target until the stored envelope
			// authenticates under it.
			continue
		}
		// Without proof for this version, this is a new selection,
		// not evidence that the current key matched pre-existing data.
		pending = append(pending, key)
	}
	if mode != recordInstanceKeys {
		return nil
	}
	for _, key := range pending {
		value := key.check(instance)
		if _, err := tx.Exec(ctx, `INSERT INTO public.instance_key_checks (domain, key_version, check_value) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, key.domain, key.version, value); err != nil {
			return errInstanceKeyPreflight
		}
		var stored []byte
		if err := tx.QueryRow(ctx, `SELECT check_value FROM public.instance_key_checks WHERE domain = $1 AND key_version = $2`, key.domain, key.version).Scan(&stored); err != nil {
			return errInstanceKeyPreflight
		}
		if !hmac.Equal(value, stored) {
			return key.refusal()
		}
	}
	return nil
}

func (key instanceKey) refusal() error {
	return config.StoredKeyMismatch(key.setting, errUnverifiedInstanceKey)
}

func verifyInstanceEnvelope(ctx context.Context, tx pgx.Tx, instance uuid.UUID, process config.Config) (uint32, error) {
	current := process.DEKWrappingKey()
	defer clear(current)
	version, previous, hasPrevious := process.PreviousDEKWrappingKey()
	defer clear(previous)
	var history []brewcrypto.WrappingKey
	if hasPrevious {
		history = append(history, brewcrypto.WrappingKey{Version: version, Material: previous})
	}
	custody, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: process.DEKWrappingKeyVersion, Material: current}, history...)
	if err != nil {
		return 0, errInstanceKeyPreflight
	}
	verifiedVersion, err := brewcrypto.VerifyStoredInstanceEnvelope(ctx, tx, instance, custody)
	if err != nil {
		if errors.Is(err, brewcrypto.ErrInstanceEnvelopeKey) {
			return 0, config.StoredKeyMismatch("BREWMDM_DEK_WRAPPING_KEY", err)
		}
		return 0, errInstanceKeyPreflight
	}
	return verifiedVersion, nil
}
