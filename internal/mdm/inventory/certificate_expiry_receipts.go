package inventory

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

type positiveExpiryReceipt struct {
	id uuid.UUID
	at time.Time
}

// Read positive evidence before a replacement deletes its old rows. Match by
// fingerprint, not list position, and never borrow from another generation,
// enrolment or source. A row predating the expiry-receipt writer has no evidence.
func priorCertificateExpiryReceipts(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, source string, observedAt time.Time, certificates []Certificate) (map[string]positiveExpiryReceipt, error) {
	fingerprints := make([]string, 0, len(certificates))
	for _, certificate := range certificates {
		if certificate.State == CertificateParsed && !observedAt.Before(*certificate.NotAfter) {
			fingerprints = append(fingerprints, *certificate.SHA256)
		}
	}
	if len(fingerprints) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (c.sha256_fingerprint)
    c.sha256_fingerprint, r.last_positive_receipt_id, r.last_positive_at
 FROM mdm_device_certificates c
 JOIN mdm_device_certificate_expiry_receipts r USING (enrolment_id, source, item_key)
 WHERE c.enrolment_id=$1 AND c.source=$2 AND c.state='parsed' AND c.sha256_fingerprint=ANY($3::text[])
   AND r.last_positive_at < c.not_after AND `+CurrentCertificatePredicate("c")+`
 ORDER BY c.sha256_fingerprint, r.last_positive_at DESC, r.last_positive_receipt_id`, enrolmentID, source, fingerprints)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	prior := make(map[string]positiveExpiryReceipt)
	for rows.Next() {
		var fingerprint string
		var receipt positiveExpiryReceipt
		if err := rows.Scan(&fingerprint, &receipt.id, &receipt.at); err != nil {
			return nil, err
		}
		prior[fingerprint] = receipt
	}
	return prior, rows.Err()
}

// RefreshDeclarativeCertificateExpiryReceipts gives a fresh authenticated
// arrival of the last-applied report its own observation. It confirms only
// parsed certificates named in that arrival which still belong to the retained
// report. It cannot add an inventory row or update other report effects.
func RefreshDeclarativeCertificateExpiryReceipts(ctx context.Context, tx pgx.Tx, enrolmentID, reportID uuid.UUID, observedAt time.Time, items []statusfacts.ItemValue) error {
	for _, item := range items {
		if item.Name != declarativeCertificateItem || item.Value == nil {
			continue
		}
		certificates, _, ok := ParseDeclarativeCertificates(item.Value)
		if !ok {
			return nil
		}
		keys, fingerprints := make([]string, 0, len(certificates)), make([]string, 0, len(certificates))
		for _, certificate := range certificates {
			if certificate.State == CertificateParsed {
				keys = append(keys, certificate.Key)
				fingerprints = append(fingerprints, *certificate.SHA256)
			}
		}
		if len(keys) == 0 {
			return nil
		}
		_, err := tx.Exec(ctx, `INSERT INTO mdm_device_certificate_expiry_receipts AS prior
    (enrolment_id, source, item_key, receipt_id, observed_at, last_positive_receipt_id, last_positive_at)
 SELECT c.enrolment_id, c.source, c.item_key, $3::uuid, $4::timestamptz,
    CASE WHEN $4 < c.not_after THEN $3 END, CASE WHEN $4 < c.not_after THEN $4 END
 FROM mdm_device_certificates c
 JOIN unnest($5::text[], $6::text[]) AS confirmed(item_key, fingerprint)
   ON confirmed.item_key=c.item_key AND confirmed.fingerprint=c.sha256_fingerprint
 WHERE c.enrolment_id=$1 AND c.source='declarative' AND c.report_id=$2 AND c.state='parsed'
   AND `+CurrentCertificatePredicate("c")+`
 ON CONFLICT (enrolment_id, source, item_key) DO UPDATE SET
    receipt_id=excluded.receipt_id, observed_at=excluded.observed_at,
    last_positive_receipt_id=COALESCE(excluded.last_positive_receipt_id, prior.last_positive_receipt_id),
    last_positive_at=COALESCE(excluded.last_positive_at, prior.last_positive_at)`, enrolmentID, reportID, uuid.New(), observedAt, keys, fingerprints)
		return err
	}
	return nil
}
