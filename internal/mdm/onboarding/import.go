package onboarding

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// ImportExisting installs a hand-issued identity without replacing existing custody.
// It is a host operator boundary, never an owner HTTP upload or a renewal path.
func (custody *PostgresCustody) ImportExisting(ctx context.Context, keyDER, certificate []byte, topic, accountHint string) error {
	if custody == nil || custody.pool == nil || custody.envelope == nil || len(keyDER) > MaxCSRBytes || len(certificate) > MaxCSRBytes || !validAccountHint(accountHint) || strings.TrimSpace(accountHint) != accountHint {
		return ErrUnavailable
	}
	var envelope asn1.RawValue
	remaining, err := asn1.Unmarshal(keyDER, &envelope)
	if err != nil || len(remaining) != 0 {
		return ErrUnavailable
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return ErrUnavailable
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 || key.Validate() != nil {
		return ErrUnavailable
	}
	facts, err := ParsePushCertificate(certificate, &key.PublicKey, custody.now().UTC())
	if err != nil {
		return ErrInvalidCertificate
	}
	if topic != "" && facts.Topic != topic {
		return ErrTopicChanged
	}
	topic = facts.Topic
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return ErrUnavailable
	}

	return custody.withTransaction(ctx, func(tx pgx.Tx) error {
		var pending, rows int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_push_onboarding_sessions),(SELECT count(*) FROM mdm_push_custody)`).Scan(&pending, &rows); err != nil {
			return ErrUnavailable
		}
		if pending != 0 {
			return ErrConflict
		}
		existing, err := mdmdb.New(tx).LockMDMPushCredentialForOnboarding(ctx)
		if err == nil {
			if rows != 1 || !existing.PushTopic.Valid || existing.PushTopic.String != topic || !existing.ExpiresAt.Valid || !existing.ExpiresAt.Time.Equal(facts.ExpiresAt) || !existing.AccountHint.Valid || existing.AccountHint.String != accountHint {
				return ErrConflict
			}
			id, version, err := parseCoordinate(Coordinate{Reference: existing.SecretReference, VersionLocator: existing.SecretVersionLocator})
			if err != nil || version != fullCustodyVersion {
				return ErrConflict
			}
			row, err := mdmdb.New(tx).GetMDMPushCustody(ctx, pgconv.ZeroToNullUUID(id))
			if err != nil || validateCustodyRow(row) != nil || row.CustodyVersion != fullCustodyVersion || !bytes.Equal(row.PublicKeyDer, publicDER) {
				return ErrConflict
			}
			retainedKey, err := custody.envelope.OpenMDMPushCredential(ctx, id.String(), sealedKey(row))
			if err != nil {
				return ErrUnavailable
			}
			defer clear(retainedKey)
			retainedCertificate, err := custody.envelope.OpenMDMPushCredential(ctx, uuid.UUID(row.CertificateRecordID.Bytes).String(), sealedCertificate(row))
			if err != nil {
				return ErrUnavailable
			}
			defer clear(retainedCertificate)
			if !bytes.Equal(retainedKey, keyDER) || !bytes.Equal(retainedCertificate, facts.DER) || !bytes.Equal(row.CertificateDigest, digestBytes(facts.DER)) {
				return ErrConflict
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if rows != 0 {
			return ErrConflict
		}
		if err := requireEnrolledTopic(ctx, tx, topic); err != nil {
			return err
		}
		id := uuid.New()
		certificateID := certificateRecordID(id)
		sealedKey, err := custody.envelope.SealMDMPushCredential(ctx, id.String(), keyDER)
		if err != nil || sealedKey.DEKGeneration != 1 || sealedKey.AADVersion != 1 {
			return ErrUnavailable
		}
		sealedCertificate, err := custody.envelope.SealMDMPushCredential(ctx, certificateID.String(), facts.DER)
		if err != nil || sealedCertificate.DEKGeneration != 1 || sealedCertificate.AADVersion != 1 {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_push_custody(custody_id,custody_version,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag,public_key_der,public_key_digest,certificate_record_id,certificate_nonce,certificate_ciphertext,certificate_tag,certificate_digest)
VALUES($1,2,1,1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, sealedKey.Nonce, sealedKey.Ciphertext, sealedKey.Tag, publicDER, digestBytes(publicDER), certificateID, sealedCertificate.Nonce, sealedCertificate.Ciphertext, sealedCertificate.Tag, digestBytes(facts.DER)); err != nil {
			return ErrUnavailable
		}
		coordinate := coordinate(id, fullCustodyVersion)
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint) VALUES('push-certificate',$1,$2,$3,$4,$5)`, coordinate.Reference, coordinate.VersionLocator, topic, facts.ExpiresAt, accountHint); err != nil {
			return ErrUnavailable
		}
		return nil
	})
}
