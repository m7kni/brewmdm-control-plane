// Package configvariable reads text values for configuration delivery. It
// does not admit targets or change assignments.
package configvariable

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// EmailOpener opens the existing verified contact projection, not a sign-in identity.
type EmailOpener interface {
	OpenEmailIdentity(context.Context, string, brewcrypto.SealedEmailIdentity) ([]byte, error)
}

// ErrContactUnavailable means that an assigned user has a verified contact and
// custody could not open it now.
var ErrContactUnavailable = errors.New("configuration variable contact unavailable")

// Endpoint finds the active endpoint explicitly correlated to an already
// admitted MDM channel. A second live correlation makes the link ambiguous.
func Endpoint(ctx context.Context, tx pgx.Tx, channel string) (uuid.UUID, error) {
	var endpoint uuid.UUID
	err := tx.QueryRow(ctx, `SELECT endpoint.id
FROM mdm_agent_device_correlations correlation
JOIN managed_endpoints endpoint ON endpoint.id=correlation.agent_device_id
WHERE correlation.device_channel_id=$1 AND correlation.status='verified'
  AND endpoint.status='active' AND endpoint.retired_at IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM mdm_agent_device_correlations other
    JOIN mdm_enrolments e ON e.device_channel_id=other.device_channel_id
    WHERE other.agent_device_id=endpoint.id AND other.device_channel_id<>$1
      AND other.status IN ('verified','high') AND e.user_channel_id IS NULL
      AND e.enabled AND NOT e.checked_out
  )`, channel).Scan(&endpoint)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	return endpoint, err
}

// AssignedName returns the current active directory user's display name or
// SCIM account name. No free-text or historical assignment acts as a fallback.
func AssignedName(ctx context.Context, tx pgx.Tx, endpoint uuid.UUID) (string, error) {
	return optionalText(tx.QueryRow(ctx, `SELECT COALESCE(NULLIF(CASE WHEN person.display_name_source='scim' THEN person.display_name END,''),scim.user_name)`+assignedDirectoryUser, endpoint))
}

// AssignedEmail returns the verified OIDC contact for the assigned directory
// identity. A user-channel caller must supply its local account short name
// as an additional exclusion: a different local account does not get the value.
// The name match is not authority to authenticate or choose an identity.
func AssignedEmail(ctx context.Context, tx pgx.Tx, opener EmailOpener, endpoint uuid.UUID, account *string) (string, error) {
	if opener == nil || endpoint == uuid.Nil || account != nil && strings.TrimSpace(*account) == "" {
		return "", nil
	}
	var id uuid.UUID
	var sealed brewcrypto.SealedEmailIdentity
	err := tx.QueryRow(ctx, `SELECT contact.id,contact.nonce,contact.ciphertext,contact.tag`+assignedDirectoryUser+`
JOIN user_email_identities contact ON contact.oidc_identity_id=identity.id AND contact.user_id=person.id
  AND contact.state='verified' AND contact.source='oidc'
WHERE ($2::text IS NULL OR scim.user_name=$2)`, endpoint, account).Scan(&id, &sealed.Nonce, &sealed.Ciphertext, &sealed.Tag)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	plain, err := opener.OpenEmailIdentity(ctx, id.String(), sealed)
	defer clear(plain)
	if err != nil {
		return "", ErrContactUnavailable
	}
	return string(plain), nil
}

const assignedDirectoryUser = `
FROM device_directory_assignments a
JOIN scim_identities scim ON scim.oidc_issuer=a.provider AND scim.oidc_subject=a.subject_id AND scim.active
JOIN oidc_identities identity ON identity.id=scim.oidc_identity_id AND identity.user_id=scim.user_id
  AND identity.issuer=a.provider AND identity.subject=a.subject_id AND identity.state='active'
JOIN oidc_connections connection ON connection.id=identity.connection_id AND connection.id=scim.connection_id AND connection.state='active'
JOIN users person ON person.id=scim.user_id AND person.state='active'
  AND a.device_id=$1 AND a.kind='user' AND a.verified AND a.ended_at IS NULL`

// DeviceName reads the acknowledged name for this enrolment. Reauthentication
// clears the queue, which invalidates the observation's provenance.
func DeviceName(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (string, error) {
	return optionalText(tx.QueryRow(ctx, `SELECT f.value #>> '{}' FROM mdm_inventory_facts f`+inventory.AcknowledgedInformationJoins+`
WHERE f.enrolment_id=$1 AND f.path=$2 AND f.request_type='DeviceInformation' AND jsonb_typeof(f.value)='string'`, enrolment, inventory.DeviceNamePath))
}

// Details are operator-maintained metadata on the verified endpoint.
type Details struct{ Department, Location, AssetTag string }

// DeviceDetails reads the endpoint's current metadata, if present.
func DeviceDetails(ctx context.Context, tx pgx.Tx, endpoint uuid.UUID) (Details, error) {
	var facts Details
	err := tx.QueryRow(ctx, `SELECT COALESCE(department,''),COALESCE(location,''),COALESCE(asset_tag,'') FROM device_details WHERE device_id=$1`, endpoint).
		Scan(&facts.Department, &facts.Location, &facts.AssetTag)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return facts, err
}

// CustomAttribute uses a current definition and its matching report. An
// omitted, deleted or retyped value does not fall back to an older report. A
// report accepted before the definition's current publication (it was removed
// and later republished under the same id) is stale and does not resolve.
func CustomAttribute(ctx context.Context, tx pgx.Tx, endpoint uuid.UUID, id uuid.UUID) (string, error) {
	rows, err := tx.Query(ctx, `SELECT canonical_document, created_at FROM custom_attribute_definition_sets ORDER BY revision DESC`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var valueType string
	var published time.Time
	found := false
	for rows.Next() {
		var raw []byte
		var created time.Time
		if err := rows.Scan(&raw, &created); err != nil {
			return "", err
		}
		set, err := protocol.DecodeCustomAttributeDefinitionsV1(raw)
		if err != nil {
			return "", errors.New("configuration variable definitions unavailable")
		}
		has := false
		for _, definition := range set.Definitions {
			if definition.DefinitionID == id.String() {
				has = true
				if !found {
					valueType = definition.ValueType
				}
			}
		}
		if !has {
			break
		}
		// The latest set must hold the definition; earlier sets extend the
		// unbroken run back to the revision that first published it.
		found, published = true, created
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if !found {
		return "", nil
	}
	rows.Close()
	return optionalText(tx.QueryRow(ctx, `SELECT v.value #>> '{}' FROM custom_attribute_values v
JOIN custom_attribute_reports report ON report.device_id=v.device_id AND report.collected_at=v.collected_at
WHERE v.device_id=$1 AND v.definition_id=$2 AND v.value_type=$3 AND v.accepted_at>=$4
  AND v.collected_at<=v.accepted_at AND (v.value_type, jsonb_typeof(v.value)) IN
    (('string','string'),('date-time','string'),('integer','number'),('boolean','boolean'))`, endpoint, id, valueType, published))
}

func optionalText(row pgx.Row) (string, error) {
	var text string
	err := row.Scan(&text)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return text, err
}
