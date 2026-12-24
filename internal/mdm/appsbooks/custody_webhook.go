package appsbooks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

type WebhookCoordinate struct {
	UnitID, VersionID, EndpointID uuid.UUID
	EligibilityRevision           int64
}
type RegistrationVerifier func(context.Context, []byte, []byte, Unit, uuid.UUID) (VerifiedLibrary, error)
type eligibility struct {
	revision                                          int64
	version, unit, endpoint, registration, credential uuid.UUID
	state                                             string
	notBefore, deadline                               time.Time
}

func readEligibility(ctx context.Context, tx pgx.Tx, version uuid.UUID) (eligibility, error) {
	var e eligibility
	err := tx.QueryRow(ctx, `SELECT version_id,unit_id,endpoint_id,registration_id,credential_version,state,not_before,deadline,revision FROM mdm_apps_books_webhook_eligibility WHERE version_id=$1 FOR UPDATE`, version).Scan(&e.version, &e.unit, &e.endpoint, &e.registration, &e.credential, &e.state, &e.notBefore, &e.deadline, &e.revision)
	return e, err
}

// Caller holds the unit prefix. A fresh version cannot bypass another
// registration's expired uncertain send/drain. No expiry is proof of drainage.
func requireWebhookSubmission(ctx context.Context, tx pgx.Tx, unit uuid.UUID, now time.Time) error {
	var unresolved bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_webhook_eligibility WHERE unit_id=$1 AND state IN ('sending','draining') AND deadline<=$2)`, unit, now).Scan(&unresolved); err != nil {
		return err
	}
	if unresolved {
		return ErrConflict
	}
	return nil
}

func (c *Custody) StageWebhook(ctx context.Context, session auth.Session, unit, endpoint uuid.UUID, expected int64) (WebhookCoordinate, error) {
	if err := c.enabled(); err != nil {
		return WebhookCoordinate{}, err
	}
	ctx, cancel := c.operation(ctx)
	defer cancel()
	if unit == uuid.Nil || endpoint == uuid.Nil || expected < 0 {
		return WebhookCoordinate{}, ErrInvalid
	}
	var h custodyHead
	var credential custodyRecord
	var until time.Time
	err := c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		var err error
		h, err = lockCustody(ctx, tx, unit)
		if err != nil {
			return err
		}
		if h.quarantined || !h.version.Valid || h.eligibility != expected {
			return ErrConflict
		}
		credential, err = readCustodyRecord(ctx, tx, uuid.UUID(h.version.Bytes))
		if err != nil {
			return err
		}
		now, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if credential.kind != "runtime-token" || !credential.expiry.Time.After(now) {
			return ErrCustody
		}
		if err = requireWebhookSubmission(ctx, tx, unit, now); err != nil {
			return err
		}
		var count int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_apps_books_webhook_eligibility WHERE unit_id=$1 AND state<>'retired'`, unit).Scan(&count); err != nil {
			return err
		}
		if count >= c.bounds.WebhookEligibleVersions {
			return ErrConflict
		}
		until, err = deadline(now, c.bounds.WebhookOverlapSeconds)
		until = earlier(until, credential.expiry.Time)
		return err
	})
	if err != nil {
		return WebhookCoordinate{}, err
	}
	secret, err := c.randomWebhook()
	if err != nil {
		return WebhookCoordinate{}, err
	}
	defer clear(secret)
	b := custodyBinding{FormatVersion: 1, RecordKind: "webhook-secret", InstanceID: c.config.InstanceID, UnitID: unit, LibraryUID: h.unit.UID, RecordID: uuid.New(), MdmInfo: h.unit.MdmInfo, ExpiresAt: credential.expiry.Time, EndpointID: &endpoint, Material: secret}
	sealed, err := c.seal(ctx, b)
	if err != nil {
		return WebhookCoordinate{}, ErrCustody
	}
	err = c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		current, err := lockCustody(ctx, tx, unit)
		if err != nil {
			return err
		}
		now, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if current.quarantined || current.revision != h.revision || current.eligibility != expected || !until.After(now) {
			return ErrConflict
		}
		if err = requireWebhookSubmission(ctx, tx, unit, now); err != nil {
			return err
		}
		var count int
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_apps_books_webhook_eligibility WHERE unit_id=$1 AND state<>'retired'`, unit).Scan(&count); err != nil {
			return err
		}
		if count >= c.bounds.WebhookEligibleVersions {
			return ErrConflict
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_webhook_endpoints(id,unit_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, endpoint, unit); err != nil {
			return err
		}
		var endpointUnit uuid.UUID
		if err = tx.QueryRow(ctx, `SELECT unit_id FROM mdm_apps_books_webhook_endpoints WHERE id=$1`, endpoint).Scan(&endpointUnit); err != nil {
			return err
		}
		if endpointUnit != unit {
			return ErrConflict
		}
		if err = insertCustodyRecord(ctx, tx, b, h.revision, uuid.MustParse(session.UserID), sealed, nil, nil); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_apps_books_webhook_eligibility(version_id,unit_id,endpoint_id,registration_id,credential_version,state,not_before,deadline) VALUES($1,$2,$3,$4,$5,'staged',$6,$7)`, b.RecordID, unit, endpoint, uuid.New(), uuid.UUID(h.version.Bytes), now, until); err != nil {
			return err
		}

		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_custody_heads SET eligibility_revision=eligibility_revision+1 WHERE unit_id=$1`, unit); err != nil {
			return err
		}
		return custodyEvent(ctx, tx, unit, b.RecordID, uuid.MustParse(session.UserID), "webhook-staged")
	})
	if err != nil {
		return WebhookCoordinate{}, err
	}
	return WebhookCoordinate{unit, b.RecordID, endpoint, expected + 1}, nil
}

// RegisterWebhook registers a staged version with the caller's provider client.
// The staged secret already verifies inbound notifications before provider I/O.
// An uncertain registration cannot be retried and cannot retire the previous
// active version. The server exposes no route for it.
func (c *Custody) RegisterWebhook(ctx context.Context, session auth.Session, coordinate WebhookCoordinate, verify RegistrationVerifier) error {
	if err := c.enabled(); err != nil {
		return err
	}
	if verify == nil {
		return ErrInvalid
	}
	ctx, cancel := c.operation(ctx)
	defer cancel()
	var r custodyRecord
	var h custodyHead
	var e eligibility
	err := c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		var err error
		h, err = lockCustody(ctx, tx, coordinate.UnitID)
		if err != nil {
			return err
		}
		e, err = readEligibility(ctx, tx, coordinate.VersionID)
		if err != nil {
			return err
		}
		now, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if err = requireWebhookSubmission(ctx, tx, coordinate.UnitID, now); err != nil {
			return err
		}
		if h.quarantined || h.eligibility != coordinate.EligibilityRevision || e.unit != coordinate.UnitID || e.endpoint != coordinate.EndpointID || e.state != "staged" || !e.deadline.After(now) || !h.version.Valid || uuid.UUID(h.version.Bytes) != e.credential {
			return ErrConflict
		}
		r, err = readCustodyRecord(ctx, tx, e.version)
		return err
	})
	if err != nil {
		return err
	}
	b, err := c.open(ctx, r)
	if err != nil {
		return ErrCustody
	}
	defer clear(b.Material)
	err = c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		current, err := lockCustody(ctx, tx, e.unit)
		if err != nil {
			return err
		}
		currentE, err := readEligibility(ctx, tx, e.version)
		if err != nil {
			return err
		}
		now, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if err = requireWebhookSubmission(ctx, tx, e.unit, now); err != nil {
			return err
		}
		if current.quarantined || current.revision != h.revision || current.eligibility != h.eligibility || currentE != e || !e.deadline.After(now) {
			return ErrConflict
		}
		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_webhook_eligibility SET state='sending' WHERE version_id=$1`, e.version); err != nil {
			return err
		}

		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_custody_heads SET eligibility_revision=eligibility_revision+1 WHERE unit_id=$1`, e.unit); err != nil {
			return err
		}
		return custodyEvent(ctx, tx, e.unit, e.version, uuid.MustParse(session.UserID), "webhook-sending")
	})
	if err != nil {
		return err
	}
	var observed VerifiedLibrary
	err = c.withCurrentToken(ctx, e.unit, e.credential, func(token []byte) error {
		err := c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
			current, err := lockCustody(ctx, tx, e.unit)
			if err != nil {
				return err
			}
			selected, err := readEligibility(ctx, tx, e.version)
			if err != nil {
				return err
			}
			now, err := databaseTime(ctx, tx)
			if err != nil {
				return err
			}
			if current.quarantined || current.revision != h.revision || current.eligibility != h.eligibility+1 || selected.state != "sending" || selected.registration != e.registration || !selected.deadline.After(now) {
				return ErrConflict
			}
			return requireWebhookSubmission(ctx, tx, e.unit, now)
		})
		if err != nil {
			return err
		}
		observed, err = verify(ctx, token, b.Material, h.unit, e.endpoint)
		return err
	})
	if err != nil {
		return err
	}
	if observed.LibraryUID != h.unit.UID || observed.MdmInfo != h.unit.MdmInfo {
		return ErrOwnership
	}
	return c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		current, err := lockCustody(ctx, tx, e.unit)
		if err != nil {
			return err
		}
		currentE, err := readEligibility(ctx, tx, e.version)
		if err != nil {
			return err
		}
		now, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if err = requireWebhookSubmission(ctx, tx, e.unit, now); err != nil {
			return err
		}
		if current.quarantined || current.revision != h.revision || current.eligibility != h.eligibility+1 || currentE.state != "sending" || currentE.registration != e.registration || !currentE.deadline.After(now) {
			return ErrConflict
		}
		drain, err := deadline(now, c.bounds.WebhookOverlapSeconds)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_webhook_eligibility SET state='draining',deadline=LEAST(deadline,$2) WHERE unit_id=$1 AND state='active'`, e.unit, drain); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_webhook_eligibility SET state='active',deadline=$2 WHERE version_id=$1`, e.version, b.ExpiresAt); err != nil {
			return err
		}

		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_custody_heads SET eligibility_revision=eligibility_revision+1 WHERE unit_id=$1`, e.unit); err != nil {
			return err
		}
		return custodyEvent(ctx, tx, e.unit, e.version, uuid.MustParse(session.UserID), "webhook-active")
	})
}

// RetireWebhook permits unsent staged disposal or a confirmed predecessor whose
// drain deadline has elapsed. Unknown sending outcomes cannot be retired merely
// because overlap expired; quarantine is the explicit fail-closed alternative.
func (c *Custody) RetireWebhook(ctx context.Context, session auth.Session, coordinate WebhookCoordinate) error {
	if err := c.enabled(); err != nil {
		return err
	}
	ctx, cancel := c.operation(ctx)
	defer cancel()
	return c.tx(ctx, &session, func(tx pgx.Tx, _ time.Time) error {
		h, err := lockCustody(ctx, tx, coordinate.UnitID)
		if err != nil {
			return err
		}
		e, err := readEligibility(ctx, tx, coordinate.VersionID)
		if err != nil {
			return err
		}
		now, err := databaseTime(ctx, tx)
		if err != nil {
			return err
		}
		if h.eligibility != coordinate.EligibilityRevision || e.unit != coordinate.UnitID || e.endpoint != coordinate.EndpointID {
			return ErrConflict
		}
		allowed := e.state == "staged"
		if e.state == "draining" && !now.Before(e.deadline) {
			var successor bool
			if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_apps_books_webhook_eligibility WHERE unit_id=$1 AND state='active' AND deadline>$2)`, e.unit, now).Scan(&successor); err != nil {
				return err
			}
			allowed = successor
		}
		if !allowed {
			return ErrConflict
		}
		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_webhook_eligibility SET state='retired' WHERE version_id=$1`, e.version); err != nil {
			return err
		}

		if _, err = tx.Exec(ctx, `UPDATE mdm_apps_books_custody_heads SET eligibility_revision=eligibility_revision+1 WHERE unit_id=$1`, e.unit); err != nil {
			return err
		}
		return custodyEvent(ctx, tx, e.unit, e.version, uuid.MustParse(session.UserID), "webhook-retired")
	})
}

// WebhookProof is an opaque, request-local custody witness. All fields are
// private; it carries no bearer and cannot be serialized into authority.
type WebhookProof struct {
	versionRevision                       int64
	custody                               *Custody
	unit, endpoint, version, registration uuid.UUID
	eligibilityRevision, endpointRevision int64
	recordDigest                          [sha256.Size]byte
	state                                 string
	notBefore, deadline                   time.Time
	body                                  []byte
	bodyDigest                            [sha256.Size]byte
}

// VerifyWebhook accepts the canonical text bearer echoed by the provider, not
// the raw random material retained in sealed custody.
func (c *Custody) VerifyWebhook(ctx context.Context, endpoint uuid.UUID, provided, body []byte) (*WebhookProof, error) {
	if err := c.enabled(); err != nil {
		return nil, err
	}
	if endpoint == uuid.Nil || len(provided) != base64.RawURLEncoding.EncodedLen(c.bounds.WebhookSecretBytes) || len(body) > c.bounds.ResponseBytes {
		return nil, ErrInvalid
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(string(provided))
	if err != nil || len(secret) != c.bounds.WebhookSecretBytes || base64.RawURLEncoding.EncodeToString(secret) != string(provided) {
		clear(secret)
		return nil, ErrInvalid
	}
	defer clear(secret)
	ctx, cancel := c.operation(ctx)
	defer cancel()
	var unit uuid.UUID
	var endpointRevision int64
	if c.config.Pool.QueryRow(ctx, `SELECT unit_id,revision FROM mdm_apps_books_webhook_endpoints WHERE id=$1`, endpoint).Scan(&unit, &endpointRevision) != nil {
		return nil, ErrOwnership
	}
	var head custodyHead
	var entries []eligibility
	var records []custodyRecord
	err = c.tx(ctx, nil, func(tx pgx.Tx, _ time.Time) error {
		var err error
		head, err = lockCustody(ctx, tx, unit)
		if err != nil {
			return err
		}
		if head.quarantined {
			return ErrOwnership
		}
		rows, err := tx.Query(ctx, `SELECT version_id FROM mdm_apps_books_webhook_eligibility WHERE unit_id=$1 AND endpoint_id=$2 AND state<>'retired' ORDER BY version_id`, unit, endpoint)
		if err != nil {
			return err
		}
		var ids []uuid.UUID
		for rows.Next() {
			var id uuid.UUID
			if err = rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
			if len(ids) > c.bounds.WebhookEligibleVersions {
				rows.Close()
				return ErrCustody
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, id := range ids {
			e, err := readEligibility(ctx, tx, id)
			if err != nil {
				return err
			}
			r, err := readCustodyRecord(ctx, tx, id)
			if err != nil {
				return err
			}
			entries = append(entries, e)
			records = append(records, r)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var proof *WebhookProof
	for i, e := range entries {
		b, err := c.open(ctx, records[i])
		if err != nil {
			return nil, ErrCustody
		}
		match := subtle.ConstantTimeCompare(secret, b.Material)
		clear(b.Material)
		if match == 1 {
			r := records[i]
			if r.unit != unit || r.uid != head.unit.UID || r.claim != head.unit.MdmInfo || r.kind != "webhook-secret" || !r.endpoint.Valid || uuid.UUID(r.endpoint.Bytes) != endpoint {
				return nil, ErrOwnership
			}
			proof = &WebhookProof{versionRevision: e.revision, custody: c, unit: unit, endpoint: endpoint, version: e.version, registration: e.registration, eligibilityRevision: head.eligibility, endpointRevision: endpointRevision, recordDigest: sha256.Sum256(r.sealed), state: e.state, notBefore: e.notBefore, deadline: e.deadline, body: append([]byte(nil), body...), bodyDigest: sha256.Sum256(body)}
		}
	}
	if proof == nil {
		return nil, ErrOwnership
	}
	return proof, nil
}
func (c *Custody) checkWebhookProof(ctx context.Context, tx pgx.Tx, p *WebhookProof) error {
	if p == nil || p.custody != c || sha256.Sum256(p.body) != p.bodyDigest {
		return ErrOwnership
	}
	head, err := lockCustody(ctx, tx, p.unit)
	if err != nil {
		return err
	}
	e, err := readEligibility(ctx, tx, p.version)
	if err != nil {
		return err
	}
	var endpointUnit uuid.UUID
	var revision int64
	if err = tx.QueryRow(ctx, `SELECT unit_id,revision FROM mdm_apps_books_webhook_endpoints WHERE id=$1`, p.endpoint).Scan(&endpointUnit, &revision); err != nil {
		return err
	}
	r, err := readCustodyRecord(ctx, tx, p.version)
	if err != nil {
		return err
	}
	var total int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_apps_books_webhook_eligibility WHERE unit_id=$1 AND state<>'retired'`, p.unit).Scan(&total); err != nil {
		return err
	}
	if total > c.bounds.WebhookEligibleVersions {
		return ErrOwnership
	}
	now, err := databaseTime(ctx, tx)
	if err != nil {
		return err
	}
	if e.revision != p.versionRevision || head.quarantined || head.eligibility != p.eligibilityRevision || endpointUnit != p.unit || revision != p.endpointRevision || e.registration != p.registration || e.endpoint != p.endpoint || e.unit != p.unit || e.state != p.state || e.state == "retired" || !e.notBefore.Equal(p.notBefore) || !e.deadline.Equal(p.deadline) || now.Before(e.notBefore) || !now.Before(e.deadline) || r.unit != p.unit || r.uid != head.unit.UID || r.claim != head.unit.MdmInfo || r.kind != "webhook-secret" || sha256.Sum256(r.sealed) != p.recordDigest || !r.endpoint.Valid || uuid.UUID(r.endpoint.Bytes) != p.endpoint || !r.expiry.Time.After(now) {
		return ErrOwnership
	}
	return nil
}
func (c *Custody) ApplyWebhookProof(ctx context.Context, proof *WebhookProof) error {
	if err := c.enabled(); err != nil {
		return err
	}
	ctx, cancel := c.operation(ctx)
	defer cancel()
	return c.tx(ctx, nil, func(tx pgx.Tx, _ time.Time) error {
		if err := c.checkWebhookProof(ctx, tx, proof); err != nil {
			return err
		}
		var notice Notification
		var top map[string]json.RawMessage
		if strictBindingJSON(proof.body, &top) != nil || len(top) != 4 || string(top["notification"]) == "null" || top["notification"] == nil {
			return ErrInvalid
		}
		if strictBindingJSON(proof.body, &notice) != nil || notice.UID == "" || notice.ID == "" {
			return ErrInvalid
		}
		var expected string
		if err := tx.QueryRow(ctx, `SELECT library_uid FROM mdm_apps_books_units WHERE id=$1`, proof.unit).Scan(&expected); err != nil {
			return err
		}
		if notice.UID != expected {
			return ErrOwnership
		}
		if notice.Type == "TEST_NOTIFICATION" {
			var test map[string]json.RawMessage
			if strictBindingJSON(top["notification"], &test) != nil || test == nil || len(test) != 0 {
				return ErrInvalid
			}
			if len(notice.Notification.Assignments) != 0 || notice.Notification.EventID != "" {
				return ErrInvalid
			}
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_apps_books_webhook_auth_receipts(unit_id,notification_id,version_id,endpoint_id,registration_id,eligibility_revision,version_revision,body_sha256) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, proof.unit, notice.ID, proof.version, proof.endpoint, proof.registration, proof.eligibilityRevision, proof.versionRevision, proof.bodyDigest[:]); err != nil {
				return err
			}
			var digest []byte
			if err := tx.QueryRow(ctx, `SELECT body_sha256 FROM mdm_apps_books_webhook_auth_receipts WHERE unit_id=$1 AND notification_id=$2`, proof.unit, notice.ID).Scan(&digest); err != nil {
				return err
			}
			if !bytes.Equal(digest, proof.bodyDigest[:]) {
				return ErrConflict
			}

		} else {
			if err := applyAuthenticatedNotificationTx(ctx, tx, proof.unit, proof.body); err != nil {
				return err
			}
		}
		return c.checkWebhookProof(ctx, tx, proof)
	}, func(tx pgx.Tx, _ time.Time) error {
		if _, err := tx.Exec(ctx, `SELECT mdm_apps_books_fence_eligibility()`); err != nil {
			return ErrConflict
		}
		return c.checkWebhookProof(ctx, tx, proof)
	})
}
