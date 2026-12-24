package deviceread

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// EnrolmentIdentity is the current server-issued management identity, not a
// CertificateList observation. No subject or certificate material is exposed.
type EnrolmentIdentity struct {
	ExpiresAt               time.Time `json:"expiresAt"`
	State                   string    `json:"state"`
	ACMEReplacementRevision string    `json:"acmeReplacementRevision,omitempty"`
	// Issuer names the certificate authority that signed this identity.
	Issuer EnrolmentIdentityIssuer `json:"issuer"`
}

// EnrolmentIdentityIssuer is the built-in CA, or the operator's own by the
// identifier and name it was saved with, which outlive its retirement.
type EnrolmentIdentityIssuer struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// readEnrolmentIdentity uses the Owner's renewal window to tell whether an
// identity is due. Narrowing that window does not hide an existing attempt. An
// operator's CA may issue for less than the window, so its identities are due
// only once half of their life has passed, as the renewal sweep has it.
func readEnrolmentIdentity(ctx context.Context, tx pgx.Tx, id uuid.UUID, settings runtimesettings.Source) (*EnrolmentIdentity, error) {
	var result EnrolmentIdentity
	window := runtimesettings.MDMIdentityRenewalWindow(ctx, settings)
	var issuerID *uuid.UUID
	var issuerName *string
	err := tx.QueryRow(ctx, `SELECT i.expires_at,CASE
 WHEN i.expires_at<=statement_timestamp() THEN 'expired'
 WHEN attempt.command_id IS NULL AND (i.expires_at>statement_timestamp()+make_interval(secs=>$2)
  OR i.issuer_id IS NOT NULL AND statement_timestamp()<i.issued_at+(i.expires_at-i.issued_at)/2) THEN 'current'
 WHEN NOT e.enabled OR profile.lineage_sha256 IS NULL OR COALESCE(rights.rights_mask & $3::bigint,0)<>$3 THEN 'unavailable'
 WHEN attempt.command_id IS NULL THEN 'due'
 WHEN q.state IN ('queued','in_flight','acknowledged') AND c.expires_at>statement_timestamp() THEN 'pending'
 ELSE 'failed' END,issuer.id,issuer.display_name
 FROM mdm_enrolments e
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_scep_identities i USING(certificate_sha256,device_channel_id)
 JOIN mdm_issued_profile_identities p USING(certificate_sha256)
 LEFT JOIN mdm_enrolment_issuers issuer ON issuer.id=i.issuer_id
 LEFT JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
 LEFT JOIN mdm_identity_renewal_profiles profile ON profile.lineage_sha256=p.challenge_sha256
 LEFT JOIN LATERAL (SELECT r.command_id FROM mdm_identity_renewal_attempts r
     WHERE r.enrolment_id=e.id AND r.predecessor_sha256=i.certificate_sha256
     ORDER BY r.created_at DESC LIMIT 1) attempt ON true
 LEFT JOIN mdm_commands c ON c.id=attempt.command_id
 LEFT JOIN mdm_enrolment_queue q ON q.enrolment_id=e.id AND q.command_id=attempt.command_id
 WHERE e.id=$1 AND NOT e.checked_out AND i.revoked_at IS NULL`, id, window.Seconds(), mdmschema.AppleAccessRightBits["AllowInstallationRemoval"]).Scan(&result.ExpiresAt, &result.State, &issuerID, &issuerName)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	result.Issuer.Kind = "built-in"
	if issuerID != nil && issuerName != nil {
		result.Issuer = EnrolmentIdentityIssuer{Kind: "external", ID: issuerID.String(), Name: *issuerName}
	}
	result.ACMEReplacementRevision, err = enrol.ACMEReplacementRevision(ctx, tx, id)
	if err != nil {
		return nil, ErrUnavailable
	}
	return &result, nil
}
