package enrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// RestoreRenewalProfile recovers a template from the original signed
// mobileconfig of an active device enrolment. The consumed challenge identifies
// the lineage; neither current settings nor inventory stand in for the issued
// bytes. Only the redacted template is persisted.
func (store *PostgresIdentityStore) RestoreRenewalProfile(ctx context.Context, archive []byte) error {
	raw := bytes.Clone(archive)
	defer clear(raw)
	signed, err := pkcs7.Parse(raw)
	if err != nil {
		return ErrReplacementRefused
	}
	defer clear(signed.Content)
	profile, ok := readRenewalArchive(signed.Content)
	if !ok {
		return ErrReplacementRefused
	}
	defer clear(profile.challenge)
	lineage := sha256.Sum256(profile.challenge)
	install := mdmschema.AppleAccessRightBits["AllowInstallationRemoval"]
	if install <= 0 {
		return ErrIdentityServiceUnavailable
	}
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		var initialDER, issuedHash []byte
		var topic string
		var rights int
		var issuedAt time.Time
		err := tx.QueryRow(ctx, `SELECT
 (SELECT original.certificate_der FROM mdm_issued_profile_identities link
  JOIN mdm_scep_identities original USING(certificate_sha256)
  WHERE link.challenge_sha256=p.challenge_sha256
  ORDER BY link.linked_at,original.issued_at,link.certificate_sha256 LIMIT 1),
 (SELECT receipt.profile_sha256 FROM mdm_profile_issuance_receipts receipt WHERE receipt.challenge_sha256=p.challenge_sha256),
 e.topic,rights.rights_mask,issued.issued_at`+renewalTargetFrom+`
 JOIN mdm_issued_profile_rights issued ON issued.challenge_sha256=p.challenge_sha256
 JOIN mdm_scep_challenges challenge ON challenge.digest=p.challenge_sha256`+renewalTargetWhere+`
 AND p.challenge_sha256=$2 AND challenge.consumed_at IS NOT NULL
 AND e.topic IS NOT NULL AND issued.rights_mask=rights.rights_mask`, install, lineage[:]).Scan(&initialDER, &issuedHash, &topic, &rights, &issuedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReplacementRefused
		}
		if err != nil {
			return err
		}
		if topic != profile.topic || rights != profile.rights || !verifyRenewalArchive(signed, archive, initialDER, issuedHash, issuedAt) {
			return ErrReplacementRefused
		}
		template, err := redactRenewalProfile(signed.Content, profile)
		if err != nil {
			return err
		}
		defer clear(template)
		_, err = tx.Exec(ctx, `INSERT INTO mdm_identity_renewal_profiles(lineage_sha256,template) VALUES($1,$2) ON CONFLICT (lineage_sha256) DO NOTHING`, lineage[:], template)
		return err
	})
}

// Preserve the issued XML, including the outer and MDM UUIDs and the original
// URLs. The caller has already verified the signed payload and parsed its shape.
func redactRenewalProfile(raw []byte, profile renewalArchive) ([]byte, error) {
	payload := bytes.Replace(raw, profile.challenge, []byte(renewalChallengeMarker), 1)
	defer clear(payload)
	template := bytes.ReplaceAll(payload, []byte(profile.identityUUID), []byte(renewalIdentityUUIDMarker))
	if err := CheckReplacement(raw, template); err != nil {
		clear(template)
		return nil, ErrReplacementRefused
	}
	return template, nil
}

type renewalArchive struct {
	topic, identityUUID string
	challenge           []byte
	rights              int
}

func readRenewalArchive(raw []byte) (renewalArchive, bool) {
	var profile struct {
		Type       string `plist:"PayloadType"`
		Identifier string `plist:"PayloadIdentifier"`
		Payloads   []struct {
			Type                    string `plist:"PayloadType"`
			UUID                    string `plist:"PayloadUUID"`
			IdentityCertificateUUID string `plist:"IdentityCertificateUUID"`
			Topic                   string `plist:"Topic"`
			AccessRights            int    `plist:"AccessRights"`
			Content                 struct {
				Challenge string `plist:"Challenge"`
			} `plist:"PayloadContent"`
		} `plist:"PayloadContent"`
	}
	if plist.Unmarshal(raw, &profile) != nil || profile.Type != "Configuration" || profile.Identifier != ProfileIdentifier || len(profile.Payloads) != 2 {
		return renewalArchive{}, false
	}
	var result renewalArchive
	var identityRef string
	for _, item := range profile.Payloads {
		switch item.Type {
		case "com.apple.security.scep":
			result.identityUUID, result.challenge = item.UUID, []byte(item.Content.Challenge)
		case "com.apple.mdm":
			identityRef = item.IdentityCertificateUUID
			result.topic, result.rights = item.Topic, item.AccessRights
		default:
			return renewalArchive{}, false
		}
	}
	id, err := canonicalid.Read(result.identityUUID)
	var decoded [32]byte
	defer clear(decoded[:])
	valid := len(result.challenge) == base64.RawURLEncoding.EncodedLen(len(decoded))
	if valid {
		_, err := base64.RawURLEncoding.Strict().Decode(decoded[:], result.challenge)
		valid = err == nil
	}
	if err != nil || id == uuid.Nil || id.String() != result.identityUUID || identityRef != result.identityUUID || !valid ||
		bytes.Count(raw, result.challenge) != 1 || bytes.Count(raw, []byte(result.identityUUID)) != 3 ||
		bytes.Contains(raw, []byte(renewalChallengeMarker)) || bytes.Contains(raw, []byte(renewalIdentityUUIDMarker)) {
		clear(result.challenge)
		return renewalArchive{}, false
	}
	return result, true
}

func verifyRenewalArchive(signed *pkcs7.PKCS7, archive, initialDER, issuedHash []byte, issuedAt time.Time) bool {
	// Downloads have a receipt for the exact delivered CMS. ADE and the host
	// issuer did not keep that receipt. Both sign with the same instance issuer
	// as SCEP, so pin the CMS signer to the original stored identity's issuer.
	if len(issuedHash) != 0 {
		digest := sha256.Sum256(archive)
		return bytes.Equal(digest[:], issuedHash)
	}
	initial, err := x509.ParseCertificate(initialDER)
	signer := signed.GetOnlySigner()
	if err != nil || signer == nil || !bytes.Equal(initial.RawIssuer, signer.RawSubject) || initial.CheckSignatureFrom(signer) != nil {
		return false
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(signer)
	return signed.VerifyWithChainAtTime(trusted, issuedAt) == nil
}
