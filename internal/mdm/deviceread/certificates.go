package deviceread

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdminventory "github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// EnrolmentCertificates is the device's certificate inventory. Status is
// observed once either source has reported (Items may then be empty) and
// unavailable before that or for an enrolment that is not active.
// ExpiryWarningSeconds is the window inside which a certificate is expiring.
// Truncated says the list may be incomplete: the last CertificateList reply
// reported more certificates than are stored, as a reply stored by an earlier
// release can.
type EnrolmentCertificates struct {
	Status               string                 `json:"status"`
	ExpiryWarningSeconds int64                  `json:"expiryWarningSeconds"`
	EvaluatedAt          *time.Time             `json:"evaluatedAt"`
	Truncated            bool                   `json:"truncated"`
	Items                []EnrolmentCertificate `json:"items"`
}

// EnrolmentCertificate is one stored certificate. State is parsed or
// unreadable (the DER could not be parsed: only the common name, is-identity
// and the fingerprint of the bytes the device sent are known). Expiry is
// expired, expiring, valid or unknown.
type EnrolmentCertificate struct {
	Source                string     `json:"source"`
	Identifier            string     `json:"identifier"`
	State                 string     `json:"state"`
	CommonName            *string    `json:"commonName"`
	Subject               *string    `json:"subject"`
	Issuer                *string    `json:"issuer"`
	SerialNumber          *string    `json:"serialNumber"`
	NotBefore             *time.Time `json:"notBefore"`
	NotAfter              *time.Time `json:"notAfter"`
	IsIdentity            *bool      `json:"isIdentity"`
	SHA256                *string    `json:"sha256"`
	DeclarationIdentifier *string    `json:"declarationIdentifier"`
	Expiry                string     `json:"expiry"`
	ObservedAt            time.Time  `json:"observedAt"`
}

// currentListFact holds an inventory fact (alias f) to the reply of a command
// still acknowledged on the enrolment's queue, as the DeviceInformation read
// does: a reauthentication clears the queue and so the reply's provenance.
const currentListFact = `EXISTS (SELECT 1 FROM mdm_enrolment_queue fq JOIN mdm_command_results fr ON fr.queue_id=fq.id AND fr.status='Acknowledged'
 WHERE fq.enrolment_id=f.enrolment_id AND fq.command_id=f.command_id AND fq.state='acknowledged')`

func unavailableCertificates() EnrolmentCertificates {
	return EnrolmentCertificates{Status: "unavailable", ExpiryWarningSeconds: int64(mdminventory.CertificateExpiryWindow() / time.Second), Items: []EnrolmentCertificate{}}
}

// readEnrolmentCertificates reads both sources, soonest expiry first, and
// classifies each against the database clock. Every stored certificate is
// returned; the list is marked truncated when the last reply reported more than
// are stored.
func readEnrolmentCertificates(ctx context.Context, tx pgx.Tx, id uuid.UUID) (EnrolmentCertificates, error) {
	result := unavailableCertificates()
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil {
		return result, ErrUnavailable
	}
	var reported bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_certificates c WHERE c.enrolment_id=$1 AND `+mdminventory.CurrentCertificatePredicate("c")+`)
 OR EXISTS(SELECT 1 FROM mdm_inventory_facts f WHERE f.enrolment_id=$1 AND f.path='CertificateList/_observedCount' AND `+currentListFact+`)
 OR `+mdminventory.CurrentDeclarativeReportPredicate("$1")+``, id).Scan(&reported); err != nil {
		return result, ErrUnavailable
	}
	if !reported {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT c.source,c.item_key,c.state,c.common_name,c.subject,c.issuer,c.serial_number,c.not_before,c.not_after,c.is_identity,c.sha256_fingerprint,c.declaration_identifier,c.observed_at
 FROM mdm_device_certificates c WHERE c.enrolment_id=$1 AND `+mdminventory.CurrentCertificatePredicate("c")+`
 ORDER BY c.not_after ASC NULLS LAST, c.source, c.item_key`, id)
	if err != nil {
		return result, ErrUnavailable
	}
	defer rows.Close()
	window := mdminventory.CertificateExpiryWindow()
	for rows.Next() {
		var item EnrolmentCertificate
		if err := rows.Scan(&item.Source, &item.Identifier, &item.State, &item.CommonName, &item.Subject, &item.Issuer, &item.SerialNumber, &item.NotBefore, &item.NotAfter, &item.IsIdentity, &item.SHA256, &item.DeclarationIdentifier, &item.ObservedAt); err != nil {
			return result, ErrUnavailable
		}
		item.NotBefore, item.NotAfter, item.ObservedAt = utcTime(item.NotBefore), utcTime(item.NotAfter), item.ObservedAt.UTC()
		item.Expiry = mdminventory.ExpiryState(item.NotAfter, now, window)
		result.Items = append(result.Items, item)
	}
	if rows.Err() != nil {
		return result, ErrUnavailable
	}
	var listObserved *int
	var listStored int
	if err := tx.QueryRow(ctx, `SELECT (SELECT (f.value#>>'{}')::int FROM mdm_inventory_facts f WHERE f.enrolment_id=$1 AND f.path='CertificateList/_observedCount' AND jsonb_typeof(f.value)='number' AND `+currentListFact+`),
 (SELECT count(*) FROM mdm_device_certificates c WHERE c.enrolment_id=$1 AND c.source=$2 AND `+mdminventory.CurrentCertificatePredicate("c")+`)`, id, mdminventory.CertificateSourceList).Scan(&listObserved, &listStored); err != nil {
		return result, ErrUnavailable
	}
	if listObserved != nil && *listObserved > listStored {
		result.Truncated = true
	}
	evaluated := now.UTC()
	result.Status, result.EvaluatedAt = "observed", &evaluated
	return result, nil
}
