package enrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/micromdm/plist"
)

// Bind the choice to one signer without publishing its certificate fingerprint.
func otaRevision(predecessor []byte) [32]byte {
	return sha256.Sum256(append([]byte("brewmdm.ota-identity/v1\x00"), predecessor...))
}

// ACMEReplacementRevision is absent unless an explicit request could replace
// this device's current SCEP identity. The write repeats this under the channel lock.
func ACMEReplacementRevision(ctx context.Context, tx pgx.Tx, id uuid.UUID) (string, error) {
	target, err := otaTarget(ctx, tx, id, false, uuid.Nil)
	if errors.Is(err, ErrReplacementRefused) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	revision := otaRevision(target.predecessor)
	return hex.EncodeToString(revision[:]), nil
}

type otaIdentity struct {
	predecessor, template []byte
	now, expires          time.Time
}

// Only downloaded OTA profiles have this receipt. An ADE or host profile,
// even with identical MDM coordinates, cannot opt into protocol migration.
func otaTarget(ctx context.Context, tx pgx.Tx, id uuid.UUID, attested bool, delivery uuid.UUID) (otaIdentity, error) {
	var target otaIdentity
	var profileID, mdmID uuid.UUID
	var platform, product, version string
	install := mdmschema.AppleAccessRightBits["AllowInstallationRemoval"]
	if install <= 0 {
		return target, ErrIdentityServiceUnavailable
	}
	err := tx.QueryRow(ctx, `SELECT i.certificate_sha256,r.template,clock_timestamp(),i.expires_at,
 receipt.profile_uuid,receipt.mdm_uuid,d.platform,d.model_identifier,d.os_version`+renewalTargetFrom+`
 JOIN mdm_identity_renewal_profiles r ON r.lineage_sha256=p.challenge_sha256
 JOIN mdm_profile_issuance_receipts receipt ON receipt.challenge_sha256=p.challenge_sha256
 JOIN mdm_scep_challenges original ON original.digest=p.challenge_sha256
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id`+renewalTargetWhere+`
 AND e.id=$2 AND NOT e.ade AND original.protocol='scep' AND original.consumed_at IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_ade_profile_provenance ade WHERE ade.challenge_sha256=p.challenge_sha256)
 AND d.serial_number<>'' AND d.platform IN ('macos','ios') AND d.model_identifier IS NOT NULL AND d.os_version IS NOT NULL
 AND (d.platform<>'macos' OR d.apple_silicon IS DISTINCT FROM false)
 AND EXISTS(SELECT 1 FROM mdm_acme_enrolment_attestations att WHERE att.certificate_sha256=i.certificate_sha256)=$3
 AND CASE WHEN $4::uuid='00000000-0000-0000-0000-000000000000' THEN
 NOT EXISTS(SELECT 1 FROM mdm_identity_renewal_attempts pending
 WHERE pending.enrolment_id=e.id AND pending.predecessor_sha256=i.certificate_sha256
 AND pending.created_at>clock_timestamp()-make_interval(secs=>$5))
 ELSE EXISTS(SELECT 1 FROM mdm_identity_renewal_attempts attempt
 WHERE attempt.command_id=$4 AND attempt.enrolment_id=e.id AND attempt.predecessor_sha256=i.certificate_sha256
 AND attempt.successor_sha256 IS NULL AND attempt.target_protocol='acme') END`, install, id, attested, delivery, identityRenewalRetry.Seconds()).Scan(&target.predecessor, &target.template, &target.now, &target.expires, &profileID, &mdmID, &platform, &product, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return target, ErrReplacementRefused
	}
	if err != nil {
		return target, err
	}
	device := PlatformIOS
	if platform == "macos" {
		device = PlatformMacOS
	}
	if !acmeADEEligible(device, machineinfo.Metadata{Product: product, OSVersion: version}) {
		return target, ErrReplacementRefused
	}
	if strings.HasPrefix(product, "iPad") {
		if comparison, err := updateenforcement.CompareVersions(version, "16.1"); err != nil || comparison < 0 {
			return target, ErrReplacementRefused
		}
	}
	target.template, err = otaACMETemplate(target.template, profileID, mdmID, device)
	return target, err
}

// Replace only the canonical identity dictionary. Leave the original retained
// template untouched, including for later renewals of an attested successor.
func otaACMETemplate(raw []byte, profileID, mdmID uuid.UUID, platform Platform) ([]byte, error) {
	var p struct {
		PayloadUUID, PayloadIdentifier string
		PayloadContent                 []struct{ PayloadType, PayloadUUID, IdentityCertificateUUID, ServerURL string }
	}
	if plist.Unmarshal(raw, &p) != nil || p.PayloadUUID != profileID.String() || p.PayloadIdentifier != ProfileIdentifier || len(p.PayloadContent) != 2 {
		return nil, ErrReplacementRefused
	}
	identity, mdm := p.PayloadContent[0], p.PayloadContent[1]
	if identity.PayloadType != "com.apple.security.scep" || identity.PayloadUUID != renewalIdentityUUIDMarker || mdm.PayloadType != "com.apple.mdm" || mdm.PayloadUUID != mdmID.String() || mdm.IdentityCertificateUUID != identity.PayloadUUID {
		return nil, ErrReplacementRefused
	}
	server, err := url.Parse(mdm.ServerURL)
	if err != nil || server.Scheme != "https" || server.Host == "" || server.User != nil {
		return nil, ErrReplacementRefused
	}
	scep := url.URL{Scheme: server.Scheme, Host: server.Host, Path: scepPath}
	config := Config{Variant: Variant{Platform: platform}, Identifier: p.PayloadIdentifier, SCEPUUID: identity.PayloadUUID, ServerURL: server, SCEPURL: &scep, Issuance: ProfileIssuance{challenge: renewalChallengeMarker}}
	encode := func(acme bool) ([]byte, error) {
		config.Issuance.acme = acme
		var out bytes.Buffer
		encoder := xml.NewEncoder(&out)
		if err := encodePlistValue(encoder, identityPayload(config)); err != nil {
			return nil, err
		}
		if err := encoder.Flush(); err != nil {
			return nil, err
		}
		return out.Bytes(), nil
	}
	before, err := encode(false)
	if err != nil || len(before) == 0 || bytes.Count(raw, before) != 1 {
		return nil, ErrReplacementRefused
	}
	after, err := encode(true)
	if err != nil || len(after) == 0 {
		return nil, ErrReplacementRefused
	}
	next := bytes.Replace(raw, before, after, 1)
	return next, CheckReplacement(raw, next)
}

// QueueACMEReplacement runs within the authorised lifecycle transaction,
// after the caller has locked the channel and selected the enrolment again.
func QueueACMEReplacement(ctx context.Context, tx pgx.Tx, id, commandID uuid.UUID, expected [32]byte) error {
	target, err := otaTarget(ctx, tx, id, false, uuid.Nil)
	if err != nil {
		return err
	}
	if otaRevision(target.predecessor) != expected {
		return ErrReplacementRefused
	}
	return queueIdentityRenewal(ctx, tx, id, commandID, target.predecessor, target.now, target.expires, "acme", "protocol-migration")
}

// ReplayACMEReplacement checks the request against the original attempt,
// not the signer that happens to be active when the Owner retries.
func ReplayACMEReplacement(ctx context.Context, tx pgx.Tx, id, commandID uuid.UUID, expected [32]byte) (bool, error) {
	var original uuid.UUID
	var predecessor []byte
	err := tx.QueryRow(ctx, `SELECT enrolment_id,predecessor_sha256 FROM mdm_identity_renewal_attempts WHERE command_id=$1 AND target_protocol='acme' AND reason='protocol-migration'`, commandID).Scan(&original, &predecessor)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if original != id || otaRevision(predecessor) != expected {
		return false, ErrReplacementRefused
	}
	return true, nil
}
