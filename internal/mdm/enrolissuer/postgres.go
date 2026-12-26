package enrolissuer

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// configurationCapability is the capability every Owner method needs. It is
// the one the built-in service CA uses: both hold a certificate authority's
// secrets.
const configurationCapability = authz.EndpointSecretsManage

const issuerColumns = `id,state,display_name,url_scheme,url_host,connection_dek_generation,connection_aad_version,connection_nonce,connection_ciphertext,connection_tag,trust_anchor_der,intermediates_der,trust_not_after,saved_at,activated_at`

// issuerLock serialises every change of the issuer set, so a save, an
// activation and a retirement never interleave.
const issuerLock = `SELECT pg_advisory_xact_lock(hashtext('mdm_enrolment_issuers'))`

// liveExternalToken selects the token $1 while it can still be used.
// #nosec G101 -- an SQL condition on the token digest column, not a credential.
const liveExternalToken = `digest=$1 AND protocol='scep-external' AND consumed_at IS NULL AND expires_at>clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=digest)`

// PostgresStore is the Store over the control plane database.
type PostgresStore struct {
	pool      *pgxpool.Pool
	publisher notification.TransactionalPublisher
	settings  *runtimesettings.Store
	// outageFailures is the run of failures that raises an outage.
	outageFailures uint64
}

var _ Store = (*PostgresStore)(nil)

// NewPostgresStore binds the store to the application pool and to the
// publisher its two notices go through.
func NewPostgresStore(pool *pgxpool.Pool, publisher notification.TransactionalPublisher, limits adminapi.EnrolmentIssuerLimits) (*PostgresStore, error) {
	if pool == nil || publisher == nil || limits.FailuresBeforeUnavailable == 0 {
		return nil, errors.New("enrolment issuer store needs a database pool, a notification publisher and its limits")
	}
	return &PostgresStore{pool: pool, publisher: publisher, settings: runtimesettings.NewStore(pool, runtimesettings.Shipped), outageFailures: limits.FailuresBeforeUnavailable}, nil
}

func sessionIdentity(session auth.Session) (uuid.UUID, uuid.UUID, bool) {
	actor, actorErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	ok := session.Scope == auth.GeneralSession && actorErr == nil && sessionErr == nil && actor.String() == session.UserID && sessionID.String() == session.ID
	return actor, sessionID, ok
}

// authorize checks the session inside tx and answers the acting user and the
// database clock. A read needs the capability. A change needs a person's
// session with a recent confirmation, which the console obtains in place, or
// an agent credential that carries the capability: that credential acts with
// its issuing Owner's authority and is attributed to that Owner.
func authorize(ctx context.Context, tx pgx.Tx, session auth.Session, change bool) (uuid.UUID, time.Time, error) {
	if session.AgentGrant != nil {
		if err := auth.RequireAgentGrant(ctx, tx, session, configurationCapability, change); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return uuid.Nil, time.Time{}, ErrForbidden
			}
			return uuid.Nil, time.Time{}, ErrUnavailable
		}
		actor, err := canonicalid.Read(session.UserID)
		if err != nil {
			return uuid.Nil, time.Time{}, ErrForbidden
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return uuid.Nil, time.Time{}, ErrUnavailable
		}
		return actor, now, nil
	}
	actor, sessionID, ok := sessionIdentity(session)
	if !ok {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	if change {
		// The native predicate takes the principal's row locks first; the
		// capability check then reads under the same locks.
		if auth.RequireFreshNativeAdministrativeSession(ctx, tx, actor, sessionID, now) != nil {
			return uuid.Nil, time.Time{}, ErrForbidden
		}
		err = auth.RequireFreshSessionCapability(ctx, tx, actor, sessionID, now, configurationCapability)
	} else {
		err = auth.RequireSessionCapabilityRead(ctx, tx, actor, sessionID, now, configurationCapability)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return uuid.Nil, time.Time{}, ErrForbidden
	}
	if err != nil {
		return uuid.Nil, time.Time{}, ErrUnavailable
	}
	return actor, now, nil
}

func scanIssuer(row pgx.Row) (Issuer, error) {
	var issuer Issuer
	var state string
	var generation int64
	var version int32
	var activatedAt *time.Time
	if err := row.Scan(&issuer.ID, &state, &issuer.DisplayName, &issuer.URLScheme, &issuer.URLHost, &generation, &version,
		&issuer.Connection.Nonce, &issuer.Connection.Ciphertext, &issuer.Connection.Tag, &issuer.TrustAnchor, &issuer.Intermediates,
		&issuer.TrustNotAfter, &issuer.SavedAt, &activatedAt); err != nil {
		return Issuer{}, err
	}
	if generation < 0 || generation > math.MaxUint32 || version < 0 || version > math.MaxUint16 {
		return Issuer{}, ErrUnavailable
	}
	issuer.State = State(state)
	issuer.Connection.DEKGeneration, issuer.Connection.AADVersion = uint32(generation), uint16(version) // #nosec G115 -- range checked above.
	issuer.TrustNotAfter, issuer.SavedAt = issuer.TrustNotAfter.UTC(), issuer.SavedAt.UTC()
	if activatedAt != nil {
		issuer.ActivatedAt = activatedAt.UTC()
	}
	return issuer, nil
}

// unavailable keeps this package's own errors and hides every other one.
func unavailable(err error) error {
	for _, known := range []error{ErrForbidden, ErrInvalid, ErrNotFound, ErrConflict} {
		if errors.Is(err, known) {
			return err
		}
	}
	return ErrUnavailable
}

func appendAudit(ctx context.Context, tx pgx.Tx, entry audit.Entry) error {
	if audit.NewPostgresAppender().Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

// Read answers the draft, the active issuer and the active issuer's health.
func (postgres *PostgresStore) Read(ctx context.Context, session auth.Session) (Snapshot, error) {
	var snapshot Snapshot
	err := store.WithTx(ctx, postgres.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, _, err := authorize(ctx, tx, session, false); err != nil {
			return err
		}
		var err error
		if snapshot, err = readSnapshot(ctx, tx); err != nil {
			return err
		}
		if snapshot.ExpiryWarningDays, _, err = runtimesettings.CertificateExpiryThreshold.Read(ctx, postgres.settings, tx); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return Snapshot{}, unavailable(err)
	}
	return snapshot, nil
}

func readSnapshot(ctx context.Context, tx pgx.Tx) (Snapshot, error) {
	var snapshot Snapshot
	rows, err := tx.Query(ctx, `SELECT `+issuerColumns+` FROM mdm_enrolment_issuers WHERE state IN ('draft','active')`)
	if err != nil {
		return Snapshot{}, ErrUnavailable
	}
	defer rows.Close()
	for rows.Next() {
		issuer, err := scanIssuer(rows)
		if err != nil {
			return Snapshot{}, ErrUnavailable
		}
		switch issuer.State {
		case StateDraft:
			snapshot.Draft = &issuer
		case StateActive:
			snapshot.Active = &issuer
		}
	}
	if rows.Err() != nil {
		return Snapshot{}, ErrUnavailable
	}
	if snapshot.Active == nil {
		return snapshot, nil
	}
	var issuedAt, failureAt *time.Time
	var lifetime *int64
	var cause *string
	var failures int32
	err = tx.QueryRow(ctx, `SELECT last_issued_at,last_issued_lifetime_seconds,last_failure_at,last_failure_cause,consecutive_failures
FROM mdm_enrolment_issuer_health WHERE issuer_id=$1`, snapshot.Active.ID).Scan(&issuedAt, &lifetime, &failureAt, &cause, &failures)
	if errors.Is(err, pgx.ErrNoRows) {
		return snapshot, nil
	}
	if err != nil || failures < 0 {
		return Snapshot{}, ErrUnavailable
	}
	snapshot.Health.ConsecutiveFailures = uint64(failures) // #nosec G115 -- checked non-negative above.
	if issuedAt != nil {
		snapshot.Health.LastIssuedAt = issuedAt.UTC()
	}
	if lifetime != nil {
		snapshot.Health.LastIssuedLifetime = time.Duration(*lifetime) * time.Second
	}
	if failureAt != nil {
		snapshot.Health.LastFailureAt = failureAt.UTC()
	}
	if cause != nil {
		snapshot.Health.LastFailureCause = *cause
	}
	return snapshot, nil
}

// revocationsDue is every unexpired certificate from an operator's CA that
// BrewMDM no longer accepts: ledger identities that were replaced, retired or
// revoked, and certificates that never reached the ledger. The ledger decides
// for a certificate it holds: one noted as unrecorded may have been recorded
// when the device asked again, and is then in use.
const revocationsDue = `WITH due AS (
 SELECT i.certificate_sha256,i.issuer_id,i.certificate_der,NULL::bytea AS serial,i.expires_at,
 CASE WHEN state.retired THEN 'retired'
  WHEN EXISTS(SELECT 1 FROM mdm_scep_identities later WHERE later.device_channel_id=i.device_channel_id AND later.issued_at>i.issued_at) THEN 'superseded'
  ELSE 'revoked' END AS reason
 FROM mdm_scep_identities i
 CROSS JOIN LATERAL (SELECT EXISTS(SELECT 1 FROM mdm_retirement_identities r WHERE r.certificate_sha256=i.certificate_sha256)
  OR EXISTS(SELECT 1 FROM mdm_retired_device_channels r WHERE r.device_channel_id=i.device_channel_id)
  OR EXISTS(SELECT 1 FROM mdm_issued_profile_identities p JOIN mdm_retired_profile_lineages r USING(challenge_sha256) WHERE p.certificate_sha256=i.certificate_sha256) AS retired) state
 WHERE i.issuer_id IS NOT NULL AND i.expires_at>statement_timestamp() AND (i.revoked_at IS NOT NULL OR state.retired)
 UNION ALL
 SELECT leaf.certificate_sha256,leaf.issuer_id,NULL,leaf.serial,leaf.not_after,leaf.cause
 FROM mdm_enrolment_issuer_unrecorded_leaves leaf WHERE leaf.not_after>statement_timestamp()
 AND NOT EXISTS(SELECT 1 FROM mdm_scep_identities i WHERE i.certificate_sha256=leaf.certificate_sha256)
)
SELECT due.certificate_sha256,due.issuer_id,issuer.display_name,due.certificate_der,due.serial,due.expires_at,due.reason
FROM due JOIN mdm_enrolment_issuers issuer ON issuer.id=due.issuer_id
WHERE $1::timestamptz IS NULL OR due.expires_at<$1 OR (due.expires_at=$1 AND due.certificate_sha256>$2::bytea)
ORDER BY due.expires_at DESC,due.certificate_sha256 LIMIT $3`

// RevocationsDue lists the certificates an Owner should revoke at their CA.
func (postgres *PostgresStore) RevocationsDue(ctx context.Context, session auth.Session, after *RevocationCursor, limit int) ([]RevocationDue, error) {
	if limit < 1 {
		return nil, ErrInvalid
	}
	var from *time.Time
	var digest []byte
	if after != nil {
		from, digest = &after.ExpiresAt, after.SHA256[:]
	}
	var due []RevocationDue
	err := store.WithTx(ctx, postgres.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if _, _, err := authorize(ctx, tx, session, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, revocationsDue, from, digest, limit)
		if err != nil {
			return ErrUnavailable
		}
		due, err = pgx.CollectRows(rows, scanRevocationDue)
		return err
	})
	if err != nil {
		return nil, unavailable(err)
	}
	return due, nil
}

func scanRevocationDue(row pgx.CollectableRow) (RevocationDue, error) {
	var due RevocationDue
	var digest, der []byte
	if err := row.Scan(&digest, &due.IssuerID, &due.IssuerName, &der, &due.Serial, &due.ExpiresAt, &due.Reason); err != nil {
		return RevocationDue{}, err
	}
	if copy(due.SHA256[:], digest) != len(due.SHA256) {
		return RevocationDue{}, ErrUnavailable
	}
	if len(due.Serial) == 0 {
		// The ledger keeps the whole certificate, not its serial number.
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return RevocationDue{}, ErrUnavailable
		}
		due.Serial = serialBytes(certificate)
	}
	due.ExpiresAt = due.ExpiresAt.UTC()
	return due, nil
}

// Authorize checks the authority a change needs and changes nothing. The
// fresh Owner check takes row locks, so it runs in a writable transaction.
func (postgres *PostgresStore) Authorize(ctx context.Context, session auth.Session) error {
	err := store.WithTx(ctx, postgres.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, _, err := authorize(ctx, tx, session, true)
		return err
	})
	if err != nil {
		return unavailable(err)
	}
	return nil
}

// SaveDraft replaces the draft, if any, with this one and records who saved it.
func (postgres *PostgresStore) SaveDraft(ctx context.Context, session auth.Session, draft Issuer) (Issuer, error) {
	if draft.ID == uuid.Nil || draft.State != StateDraft || len(draft.TrustAnchor) == 0 {
		return Issuer{}, ErrInvalid
	}
	anchor := sha256.Sum256(draft.TrustAnchor)
	intermediates := draft.Intermediates
	if intermediates == nil {
		// A nil slice is sent as NULL, which the column refuses.
		intermediates = [][]byte{}
	}
	var saved Issuer
	err := store.WithTx(ctx, postgres.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, now, err := authorize(ctx, tx, session, true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, issuerLock); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT discard_draft_mdm_enrolment_issuer()`); err != nil {
			return ErrUnavailable
		}
		saved, err = scanIssuer(tx.QueryRow(ctx, `INSERT INTO mdm_enrolment_issuers(id,kind,state,display_name,url_scheme,url_host,
 connection_dek_generation,connection_aad_version,connection_nonce,connection_ciphertext,connection_tag,
 trust_anchor_der,trust_anchor_sha256,intermediates_der,trust_not_after,saved_by_user_id,saved_at)
VALUES($1,'external-scep','draft',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING `+issuerColumns,
			draft.ID, draft.DisplayName, draft.URLScheme, draft.URLHost, int64(draft.Connection.DEKGeneration), int32(draft.Connection.AADVersion),
			draft.Connection.Nonce, draft.Connection.Ciphertext, draft.Connection.Tag, draft.TrustAnchor, anchor[:], intermediates,
			draft.TrustNotAfter, actor, now))
		if err != nil {
			return ErrUnavailable
		}
		return appendAudit(ctx, tx, audit.NewMDMEnrolmentIssuerSaved(actor, saved.ID, saved.URLHost, anchor))
	})
	if err != nil {
		return Issuer{}, unavailable(err)
	}
	return saved, nil
}

// Activate makes the named draft the active issuer. The issuer it replaces is
// retired in the same transaction, so there is never more than one active
// issuer and never a moment without one during a replacement.
func (postgres *PostgresStore) Activate(ctx context.Context, session auth.Session, draft uuid.UUID) (Issuer, uuid.UUID, error) {
	var activated Issuer
	previous := uuid.Nil
	err := store.WithTx(ctx, postgres.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, now, err := authorize(ctx, tx, session, true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, issuerLock); err != nil {
			return ErrUnavailable
		}
		var current uuid.UUID
		err = tx.QueryRow(ctx, `SELECT id FROM mdm_enrolment_issuers WHERE state='draft'`).Scan(&current)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && current != draft {
			// Another save replaced or activated this draft meanwhile.
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		err = tx.QueryRow(ctx, `UPDATE mdm_enrolment_issuers SET state='retired',retired_by_user_id=$1,retired_at=$2 WHERE state='active' RETURNING id`, actor, now).Scan(&previous)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		activated, err = scanIssuer(tx.QueryRow(ctx, `UPDATE mdm_enrolment_issuers SET state='active',activated_by_user_id=$1,activated_at=$2 WHERE id=$3 AND state='draft' RETURNING `+issuerColumns, actor, now, draft))
		if err != nil {
			return ErrUnavailable
		}
		return appendAudit(ctx, tx, audit.NewMDMEnrolmentIssuerActivated(actor, activated.ID, previous, activated.URLHost, sha256.Sum256(activated.TrustAnchor)))
	})
	if err != nil {
		return Issuer{}, uuid.Nil, unavailable(err)
	}
	return activated, previous, nil
}

// DiscardDraft removes the named draft issuer and records who discarded it.
// An active or retired issuer is never touched.
func (postgres *PostgresStore) DiscardDraft(ctx context.Context, session auth.Session, draft uuid.UUID) (Issuer, error) {
	if draft == uuid.Nil {
		return Issuer{}, ErrInvalid
	}
	var discarded Issuer
	err := store.WithTx(ctx, postgres.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, _, err := authorize(ctx, tx, session, true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, issuerLock); err != nil {
			return ErrUnavailable
		}
		discarded, err = scanIssuer(tx.QueryRow(ctx, `SELECT `+issuerColumns+` FROM mdm_enrolment_issuers WHERE state='draft'`))
		if errors.Is(err, pgx.ErrNoRows) || err == nil && discarded.ID != draft {
			// No draft exists, or another save replaced or activated it meanwhile.
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT discard_draft_mdm_enrolment_issuer()`).Scan(&count); err != nil {
			return ErrUnavailable
		}
		if count != 1 {
			return ErrConflict
		}
		return appendAudit(ctx, tx, audit.NewMDMEnrolmentIssuerDiscarded(actor, discarded.ID, discarded.URLHost, sha256.Sum256(discarded.TrustAnchor)))
	})
	if err != nil {
		return Issuer{}, unavailable(err)
	}
	return discarded, nil
}

// Retire retires the active issuer. Tokens reserved for it stop working, and
// new SCEP identities come from the built-in CA again.
func (postgres *PostgresStore) Retire(ctx context.Context, session auth.Session) (Issuer, error) {
	var retired Issuer
	err := store.WithTx(ctx, postgres.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		actor, now, err := authorize(ctx, tx, session, true)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, issuerLock); err != nil {
			return ErrUnavailable
		}
		retired, err = scanIssuer(tx.QueryRow(ctx, `UPDATE mdm_enrolment_issuers SET state='retired',retired_by_user_id=$1,retired_at=$2 WHERE state='active' RETURNING `+issuerColumns, actor, now))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		return appendAudit(ctx, tx, audit.NewMDMEnrolmentIssuerRetired(actor, retired.ID, retired.URLHost, sha256.Sum256(retired.TrustAnchor)))
	})
	if err != nil {
		return Issuer{}, unavailable(err)
	}
	return retired, nil
}

// ActiveForReservation reads the active issuer inside a profile reservation.
// The share lock holds it against a retirement or a replacement until the
// reservation commits, so a token is never reserved for a retired issuer.
func (*PostgresStore) ActiveForReservation(ctx context.Context, tx pgx.Tx) (Issuer, bool, error) {
	if tx == nil {
		return Issuer{}, false, ErrUnavailable
	}
	issuer, err := scanIssuer(tx.QueryRow(ctx, `SELECT `+issuerColumns+` FROM mdm_enrolment_issuers WHERE state='active' FOR SHARE`))
	if errors.Is(err, pgx.ErrNoRows) {
		return Issuer{}, false, nil
	}
	if err != nil {
		return Issuer{}, false, ErrUnavailable
	}
	return issuer, true, nil
}

// TokenIssuer answers the issuer a live external token was reserved for,
// provided that issuer is still the active one.
func (postgres *PostgresStore) TokenIssuer(ctx context.Context, tokenSHA256 [32]byte) (Issuer, bool, error) {
	issuer, err := scanIssuer(postgres.pool.QueryRow(ctx, `SELECT `+issuerColumns+` FROM mdm_enrolment_issuers
WHERE state='active' AND id=(SELECT issuer_id FROM mdm_scep_challenges WHERE `+liveExternalToken+`)`, tokenSHA256[:]))
	if errors.Is(err, pgx.ErrNoRows) {
		return Issuer{}, false, nil
	}
	if err != nil {
		return Issuer{}, false, ErrUnavailable
	}
	return issuer, true, nil
}

// ClaimAttempt records an upstream attempt for a live token unless one was
// recorded within interval. One statement decides it, so two concurrent
// requests for one token cannot both reach the CA.
func (postgres *PostgresStore) ClaimAttempt(ctx context.Context, tokenSHA256 [32]byte, interval time.Duration) (bool, error) {
	if interval < 0 {
		return false, ErrInvalid
	}
	result, err := postgres.pool.Exec(ctx, `UPDATE mdm_scep_challenges SET upstream_attempted_at=clock_timestamp()
WHERE `+liveExternalToken+`
 AND (upstream_attempted_at IS NULL OR upstream_attempted_at<=clock_timestamp()-make_interval(secs => $2::double precision))`, tokenSHA256[:], interval.Seconds())
	if err != nil {
		return false, ErrUnavailable
	}
	return result.RowsAffected() == 1, nil
}

// RecordIssued notes that the issuer's CA issued a certificate BrewMDM
// accepted, and clears the run of failures and the outage it raised. The
// health row is locked first here and in RecordFailure, so the two never
// interleave.
func (postgres *PostgresStore) RecordIssued(ctx context.Context, issuer uuid.UUID, lifetime time.Duration) error {
	seconds := int64(lifetime / time.Second)
	if issuer == uuid.Nil || seconds < 1 {
		return ErrInvalid
	}
	if store.WithTx(ctx, postgres.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_issuer_health(issuer_id,last_issued_at,last_issued_lifetime_seconds,consecutive_failures)
VALUES($1,clock_timestamp(),$2,0)
ON CONFLICT (issuer_id) DO UPDATE SET last_issued_at=EXCLUDED.last_issued_at,last_issued_lifetime_seconds=EXCLUDED.last_issued_lifetime_seconds,consecutive_failures=0`, issuer, seconds); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE mdm_enrolment_issuer_outages SET cleared_at=clock_timestamp() WHERE issuer_id=$1 AND cleared_at IS NULL`, issuer)
		return err
	}) != nil {
		return ErrUnavailable
	}
	return nil
}

// RecordFailure notes one failed exchange with the issuer's CA by its closed
// cause and extends the run of failures. A run that reaches the limit raises
// one outage, and one notice, until the CA issues again. A late failure from
// an issuer that is no longer active raises none.
func (postgres *PostgresStore) RecordFailure(ctx context.Context, issuer uuid.UUID, cause string) error {
	if issuer == uuid.Nil || cause == "" {
		return ErrInvalid
	}
	if store.WithTx(ctx, postgres.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var failures int64
		if err := tx.QueryRow(ctx, `INSERT INTO mdm_enrolment_issuer_health(issuer_id,last_failure_at,last_failure_cause,consecutive_failures)
VALUES($1,clock_timestamp(),$2,1)
ON CONFLICT (issuer_id) DO UPDATE SET last_failure_at=EXCLUDED.last_failure_at,last_failure_cause=EXCLUDED.last_failure_cause,
 consecutive_failures=LEAST(mdm_enrolment_issuer_health.consecutive_failures::bigint+1,2147483647)::integer
RETURNING consecutive_failures`, issuer, cause).Scan(&failures); err != nil {
			return err
		}
		if failures < 0 || uint64(failures) < postgres.outageFailures { // #nosec G115 -- checked non-negative first.
			return nil
		}
		return postgres.publishNew(ctx, tx, notification.MDMEnrolmentIssuerUnavailable, tx.QueryRow(ctx, `INSERT INTO mdm_enrolment_issuer_outages(issuer_id,cause,failures)
SELECT id,$2,$3 FROM mdm_enrolment_issuers WHERE id=$1 AND state='active'
ON CONFLICT (issuer_id) WHERE cleared_at IS NULL DO NOTHING RETURNING id`, issuer, cause, failures))
	}) != nil {
		return ErrUnavailable
	}
	return nil
}

// publishNew reads the id an insert answered and gives one notice for that row
// in the same transaction. No new row means no notice.
func (postgres *PostgresStore) publishNew(ctx context.Context, tx pgx.Tx, event notification.EventType, inserted pgx.Row) error {
	var id uuid.UUID
	err := inserted.Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return postgres.publisher.PublishInTx(ctx, tx, event, id.String())
}

// NoteUnrecorded keeps a certificate the CA issued that is not in the
// identity ledger, and tells subscribers to revoke it at the CA. Noting the
// same certificate twice keeps the first note and gives no second notice. A
// certificate that is in the ledger, as after a repeated request, is not noted.
func (postgres *PostgresStore) NoteUnrecorded(ctx context.Context, leaf UnrecordedLeaf) error {
	if leaf.IssuerID == uuid.Nil || len(leaf.Serial) == 0 {
		return ErrInvalid
	}
	if store.WithTx(ctx, postgres.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return postgres.publishNew(ctx, tx, notification.MDMEnrolmentIssuerRevocationDue, tx.QueryRow(ctx, `INSERT INTO mdm_enrolment_issuer_unrecorded_leaves(certificate_sha256,issuer_id,serial,not_after,cause)
SELECT $1::bytea,$2::uuid,$3::bytea,$4::timestamptz,$5::text WHERE NOT EXISTS(SELECT 1 FROM mdm_scep_identities WHERE certificate_sha256=$1)
ON CONFLICT (certificate_sha256) DO NOTHING RETURNING id`, leaf.SHA256[:], leaf.IssuerID, leaf.Serial, leaf.NotAfter, leaf.Cause))
	}) != nil {
		return ErrUnavailable
	}
	return nil
}
