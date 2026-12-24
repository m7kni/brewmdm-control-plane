package mirrormaterialization

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
)

// AdmissionGrantSigner signs the mirror domain with the policy root already
// in use by the server; epoch is locked in the same admission transaction.
type AdmissionGrantSigner interface {
	SignMirrorAdmissionGrant(context.Context, pgx.Tx, int64, protocol.HomebrewMirrorArtefactAdmissionGrantV1) (string, error)
}

type PostgresRepository struct {
	pool   *pgxpool.Pool
	signer AdmissionGrantSigner
}

func NewPostgresRepository(pool *pgxpool.Pool, signer AdmissionGrantSigner) *PostgresRepository {
	return &PostgresRepository{pool: pool, signer: signer}
}

func (repository *PostgresRepository) WithinTransaction(ctx context.Context, operation func(Transaction) error) error {
	if repository == nil || repository.pool == nil || ctx == nil || operation == nil {
		return ErrUnavailable
	}
	return store.WithTx(ctx, repository.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return operation(&postgresTransaction{tx: tx, signer: repository.signer})
	})
}

type postgresTransaction struct {
	tx     pgx.Tx
	signer AdmissionGrantSigner
}

// AuthorizeOwner is materialisation job and credential revocation authority
// on the signed-in session (owner decision P4, #1550).
func (transaction *postgresTransaction) AuthorizeOwner(ctx context.Context, session auth.Session) (string, error) {
	return transaction.authorizeOwner(ctx, session, false)
}

// AuthorizeOwnerStepUp is AuthorizeOwner with the passkey window: minting a
// materialiser credential reveals a new bearer token, so it keeps the
// step-up like any other credential reveal (owner decision P4, #1550).
func (transaction *postgresTransaction) AuthorizeOwnerStepUp(ctx context.Context, session auth.Session) (string, error) {
	return transaction.authorizeOwner(ctx, session, true)
}

func (transaction *postgresTransaction) AgentCredentialExpiry(ctx context.Context, session auth.Session) (time.Time, bool, error) {
	if session.AgentGrant == nil {
		return time.Time{}, false, nil
	}
	if transaction == nil || transaction.tx == nil {
		return time.Time{}, false, ErrUnavailable
	}
	expiresAt, err := auth.AgentCredentialExpiry(ctx, transaction.tx, *session.AgentGrant)
	return expiresAt, err == nil, err
}

func (transaction *postgresTransaction) authorizeOwner(ctx context.Context, session auth.Session, stepUp bool) (string, error) {
	if transaction != nil && transaction.tx != nil && session.AgentGrant != nil {
		if _, err := canonicalid.Read(session.UserID); err != nil {
			return "", ErrUnauthorized
		}
		// An admitted agent grant: the exact use, its credential and the issuing
		// Owner are rechecked and locked in this transaction.
		if err := auth.RequireAgentGrant(ctx, transaction.tx, session, authz.PolicyActivate, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return "", ErrUnauthorized
			}
			return "", ErrUnavailable
		}
		return session.UserID, nil
	}
	userID, userErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if transaction == nil || transaction.tx == nil || userErr != nil || sessionErr != nil || session.Scope != auth.GeneralSession {
		return "", ErrUnauthorized
	}
	now, err := store.DatabaseNow(ctx, transaction.tx)
	if err != nil {
		return "", ErrUnavailable
	}
	if stepUp {
		err = auth.RequireFreshSessionCapability(ctx, transaction.tx, userID, sessionID, now, authz.PolicyActivate)
	} else {
		err = auth.RequireRoutineSessionCapability(ctx, transaction.tx, userID, sessionID, now, authz.PolicyActivate)
	}
	if err != nil {
		return "", ErrUnauthorized
	}
	return userID.String(), nil
}

func (transaction *postgresTransaction) CreateMaterialiserCredential(ctx context.Context, credentialID string, tokenDigest []byte, ownerID string, expiresAt time.Time) error {
	credential, credentialErr := canonicalid.Read(credentialID)
	owner, ownerErr := canonicalid.Read(ownerID)
	if transaction == nil || transaction.tx == nil || credentialErr != nil || ownerErr != nil || len(tokenDigest) != sha256.Size || expiresAt.IsZero() {
		return ErrInvalidInput
	}
	var instance uuid.UUID
	if err := transaction.tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		return fmt.Errorf("read materialiser instance: %w: %w", err, ErrUnavailable)
	}
	now, err := store.DatabaseNow(ctx, transaction.tx)
	if err != nil {
		return ErrUnavailable
	}
	if !expiresAt.After(now) {
		return ErrInvalidInput
	}
	if _, err := transaction.tx.Exec(ctx, `
		INSERT INTO mirror_materialiser_credentials
			(credential_id,instance_id,audience,token_digest,created_by_owner_user_id,created_at,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, credential, instance, MaterialiserAudience, tokenDigest, owner, now, expiresAt.UTC()); err != nil {
		return fmt.Errorf("insert materialiser credential: %w: %w", err, ErrUnavailable)
	}
	if err := auth.RecordAgentResource(ctx, transaction.tx, credential.String()); err != nil {
		return fmt.Errorf("attribute materialiser credential: %w: %w", err, ErrUnavailable)
	}
	return nil
}

func (transaction *postgresTransaction) RevokeMaterialiserCredential(ctx context.Context, credentialID, ownerID string) error {
	credential, credentialErr := canonicalid.Read(credentialID)
	owner, ownerErr := canonicalid.Read(ownerID)
	if transaction == nil || transaction.tx == nil || credentialErr != nil || ownerErr != nil {
		return ErrInvalidInput
	}
	now, err := store.DatabaseNow(ctx, transaction.tx)
	if err != nil {
		return ErrUnavailable
	}
	result, err := transaction.tx.Exec(ctx, `
		UPDATE mirror_materialiser_credentials SET revoked_at=$3
		WHERE credential_id=$1 AND created_by_owner_user_id=$2 AND revoked_at IS NULL`, credential, owner, now)
	if err != nil {
		return fmt.Errorf("revoke materialiser credential: %w: %w", err, ErrUnavailable)
	}
	if result.RowsAffected() != 1 {
		return ErrConflict
	}
	if err := auth.RecordAgentResource(ctx, transaction.tx, credential.String()); err != nil {
		return fmt.Errorf("attribute materialiser credential revocation: %w: %w", err, ErrUnavailable)
	}
	return nil
}

func (transaction *postgresTransaction) CreateMaterialisationJob(ctx context.Context, job MaterialisationJob) error {
	jobID, jobErr := canonicalid.Read(job.ID)
	assignmentID, assignmentErr := canonicalid.Read(job.AssignmentID)
	planID, planErr := canonicalid.Read(job.MaterialisationPlanID)
	ownerID, ownerErr := canonicalid.Read(job.CreatedByOwnerUserID)
	if transaction == nil || transaction.tx == nil || jobErr != nil || assignmentErr != nil || planErr != nil || ownerErr != nil ||
		jobID.String() != job.ID || assignmentID.String() != job.AssignmentID || planID.String() != job.MaterialisationPlanID || ownerID.String() != job.CreatedByOwnerUserID ||
		!validJobInput(job.MaterialisationJobInput) || job.AssignmentRevision > math.MaxInt64 || !validDigest43(job.Digest) || job.Digest != materialisationJobDigest(job) || job.CreatedAt.IsZero() || !job.ValidUntil.After(job.CreatedAt) {
		return ErrInvalidInput
	}
	assignmentRevision := int64(job.AssignmentRevision) // #nosec G115 -- bounded by MaxInt64 above.
	var matches bool
	if err := transaction.tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM mirror_assignments AS assignment
			JOIN brewmdm_instance_identity AS instance_record
			  ON instance_record.singleton AND instance_record.instance_id=assignment.instance_id
			WHERE assignment.assignment_id=$1 AND assignment.assignment_revision=$2 AND assignment.assignment_digest=$3
			  AND assignment.materialisation_plan_id=$4 AND assignment.materialisation_plan_digest=$5
		)`, assignmentID, assignmentRevision, job.AssignmentDigest, planID, job.MaterialisationDigest).Scan(&matches); err != nil {
		return fmt.Errorf("resolve materialisation job assignment: %w: %w", err, ErrUnavailable)
	}
	if !matches {
		return ErrConflict
	}
	if _, err := transaction.tx.Exec(ctx, `
		INSERT INTO mirror_materialisation_jobs (
			materialisation_job_id,materialisation_job_digest,assignment_id,assignment_revision,assignment_digest,
			materialisation_plan_id,materialisation_plan_digest,formula_name,bottle_tag,upstream_url,
			artefact_sha256,mirror_url,created_by_owner_user_id,created_at,valid_until
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		jobID, job.Digest, assignmentID, assignmentRevision, job.AssignmentDigest, planID, job.MaterialisationDigest,
		job.FormulaName, job.BottleTag, job.UpstreamURL, job.ArtefactSHA256, job.MirrorURL, ownerID, job.CreatedAt.UTC(), job.ValidUntil.UTC()); err != nil {
		return fmt.Errorf("insert materialisation job: %w: %w", err, ErrUnavailable)
	}
	if err := auth.RecordAgentResource(ctx, transaction.tx, jobID.String()); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (transaction *postgresTransaction) AuthorizeMaterialiser(ctx context.Context, token []byte) (MaterialiserAuthority, error) {
	if transaction == nil || transaction.tx == nil || len(token) != MaterialiserTokenBytes {
		return MaterialiserAuthority{}, ErrUnauthorized
	}
	digest := sha256.Sum256(token)
	var credentialID uuid.UUID
	var issuedBy uuid.NullUUID
	// Look up the immutable issuance link without locking the mirror row.
	// Browser revocation locks the Owner before updating that row.
	err := transaction.tx.QueryRow(ctx, `
		SELECT credential.credential_id,
			(SELECT effect.use_event_id
			 FROM api_agent_resource_effects effect
			 JOIN api_token_audit_events event ON event.id=effect.use_event_id
			 WHERE effect.resource_id=credential.credential_id
			   AND event.request_operation='POST /api/v1/homebrew-mirror-materialiser-credentials')
		FROM mirror_materialiser_credentials AS credential
		JOIN brewmdm_instance_identity AS instance_record
		  ON instance_record.singleton AND instance_record.instance_id=credential.instance_id
		WHERE credential.audience=$2 AND credential.token_digest=$1
		  AND credential.revoked_at IS NULL`, digest[:], MaterialiserAudience).Scan(&credentialID, &issuedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return MaterialiserAuthority{}, ErrUnauthorized
	}
	if err != nil {
		return MaterialiserAuthority{}, fmt.Errorf("find materialiser issuer: %w: %w", err, ErrUnavailable)
	}
	if issuedBy.Valid {
		// Ordinary agent calls briefly update the token. Allow them to
		// finish, then hold the token and its Owner through commit.
		if _, err := transaction.tx.Exec(ctx, `SET LOCAL lock_timeout = '2s'`); err != nil {
			return MaterialiserAuthority{}, ErrUnavailable
		}
		if err := auth.RequireAgentUse(ctx, transaction.tx, issuedBy.UUID, authz.PolicyActivate, true); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return MaterialiserAuthority{}, ErrUnauthorized
			}
			return MaterialiserAuthority{}, ErrUnavailable
		}
	}
	var instanceID uuid.UUID
	var expiresAt time.Time
	err = transaction.tx.QueryRow(ctx, `
		SELECT credential.instance_id,credential.expires_at
		FROM mirror_materialiser_credentials AS credential
		JOIN brewmdm_instance_identity AS instance_record
		  ON instance_record.singleton AND instance_record.instance_id=credential.instance_id
		WHERE credential.credential_id=$1 AND credential.revoked_at IS NULL
		FOR UPDATE OF credential`, credentialID).Scan(&instanceID, &expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return MaterialiserAuthority{}, ErrUnauthorized
	}
	if err != nil {
		return MaterialiserAuthority{}, fmt.Errorf("authorize materialiser: %w: %w", err, ErrUnavailable)
	}
	// A clock comparison in the locking WHERE clause runs before the lock wait:
	// PostgreSQL re-evaluates it only when the holder updated the row. Compare
	// the locked expiry with database time sampled after the lock (#232 AC4).
	if err := requireMaterialiserLiveAt(ctx, transaction.tx, expiresAt); err != nil {
		return MaterialiserAuthority{}, err
	}
	return MaterialiserAuthority{InstanceID: instanceID.String(), CredentialID: credentialID.String()}, nil
}

func (transaction *postgresTransaction) ClaimMaterialisationJob(ctx context.Context, authority MaterialiserAuthority, leaseID string, claimedAt, leaseExpiresAt time.Time) (MaterialisationJobClaim, error) {
	credentialID, credentialErr := canonicalid.Read(authority.CredentialID)
	lease, leaseErr := canonicalid.Read(leaseID)
	if transaction == nil || transaction.tx == nil || authority.InstanceID == "" || credentialErr != nil || leaseErr != nil ||
		claimedAt.IsZero() || !leaseExpiresAt.After(claimedAt) {
		return MaterialisationJobClaim{}, ErrInvalidInput
	}
	var job MaterialisationJob
	var jobID, assignmentID, planID uuid.UUID
	var revision int64
	err := transaction.tx.QueryRow(ctx, `
		SELECT job.materialisation_job_id,job.materialisation_job_digest,job.assignment_id,job.assignment_revision,
			job.assignment_digest,job.materialisation_plan_id,job.materialisation_plan_digest,job.formula_name,
			job.bottle_tag,job.upstream_url,job.artefact_sha256,job.mirror_url,job.created_by_owner_user_id,
			job.created_at,job.valid_until
		FROM mirror_materialisation_jobs AS job
		JOIN mirror_assignments AS assignment ON assignment.assignment_id=job.assignment_id
		JOIN mirror_materialiser_credentials AS credential
		  ON credential.credential_id=$1 AND credential.instance_id=assignment.instance_id
		LEFT JOIN mirror_materialisation_job_claims AS claim ON claim.materialisation_job_id=job.materialisation_job_id
		WHERE job.valid_until > $2
		  AND (claim.materialisation_job_id IS NULL OR (claim.state='active' AND claim.lease_expires_at <= $2))
		ORDER BY job.created_at,job.materialisation_job_id
		LIMIT 1`, credentialID, claimedAt.UTC()).Scan(
		&jobID, &job.Digest, &assignmentID, &revision, &job.AssignmentDigest, &planID, &job.MaterialisationDigest,
		&job.FormulaName, &job.BottleTag, &job.UpstreamURL, &job.ArtefactSHA256, &job.MirrorURL,
		&job.CreatedByOwnerUserID, &job.CreatedAt, &job.ValidUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return MaterialisationJobClaim{}, ErrRefused
	}
	if err != nil || revision < 1 {
		return MaterialisationJobClaim{}, fmt.Errorf("select materialisation job claim: %w: %w", err, ErrUnavailable)
	}
	job.ID, job.AssignmentID, job.AssignmentRevision, job.MaterialisationPlanID = jobID.String(), assignmentID.String(), uint64(revision), planID.String() // #nosec G115 -- the scanned revision is positive above.
	var generation int64
	err = transaction.tx.QueryRow(ctx, `
		INSERT INTO mirror_materialisation_job_claims
			(materialisation_job_id,lease_id,lease_generation,materialiser_credential_id,state,claimed_at,lease_expires_at)
		VALUES ($1,$2,1,$3,'active',$4,$5)
		ON CONFLICT (materialisation_job_id) DO UPDATE SET
			lease_id=EXCLUDED.lease_id,
			lease_generation=mirror_materialisation_job_claims.lease_generation+1,
			materialiser_credential_id=EXCLUDED.materialiser_credential_id,
			state='active',claimed_at=EXCLUDED.claimed_at,lease_expires_at=EXCLUDED.lease_expires_at,completed_at=NULL
		WHERE mirror_materialisation_job_claims.state='active'
		  AND mirror_materialisation_job_claims.lease_expires_at <= EXCLUDED.claimed_at
		RETURNING lease_generation`, jobID, lease, credentialID, claimedAt.UTC(), leaseExpiresAt.UTC()).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return MaterialisationJobClaim{}, ErrRefused
	}
	if err != nil || generation < 1 {
		return MaterialisationJobClaim{}, fmt.Errorf("claim materialisation job: %w: %w", err, ErrUnavailable)
	}
	// The upsert can wait on the claim row, and claimedAt was sampled before it.
	// Re-check the credential and the job against database time after that wait;
	// an error here rolls the new lease back.
	now, err := store.DatabaseNow(ctx, transaction.tx)
	if err != nil {
		return MaterialisationJobClaim{}, ErrUnavailable
	}
	if err := materialiserCredentialLive(ctx, transaction.tx, credentialID, now); err != nil {
		return MaterialisationJobClaim{}, err
	}
	if !job.ValidUntil.After(now) {
		return MaterialisationJobClaim{}, ErrRefused
	}
	return MaterialisationJobClaim{Job: job, LeaseID: lease.String(), LeaseGeneration: uint64(generation), LeaseExpiresAt: leaseExpiresAt.UTC()}, nil // #nosec G115 -- the scanned generation is positive above.
}

func (transaction *postgresTransaction) StoreMaterialisation(ctx context.Context, record MaterialisationRecord) error {
	recordID, recordErr := canonicalid.Read(record.ID)
	receiptID, receiptErr := canonicalid.Read(record.ReceiptID)
	jobID, jobErr := canonicalid.Read(record.MaterialisationJobID)
	leaseID, leaseErr := canonicalid.Read(record.ClaimLeaseID)
	planID, planErr := canonicalid.Read(record.MaterialisationPlanID)
	credentialID, credentialErr := canonicalid.Read(record.MaterialiserCredentialID)
	if transaction == nil || transaction.tx == nil || recordErr != nil || receiptErr != nil || jobErr != nil || leaseErr != nil || planErr != nil || credentialErr != nil ||
		recordID.String() != record.ID || receiptID.String() != record.ReceiptID || jobID.String() != record.MaterialisationJobID || leaseID.String() != record.ClaimLeaseID ||
		planID.String() != record.MaterialisationPlanID || credentialID.String() != record.MaterialiserCredentialID || !validRecord(record) || record.ClaimLeaseGeneration > math.MaxInt64 {
		return ErrInvalidInput
	}
	claimLeaseGeneration := int64(record.ClaimLeaseGeneration) // #nosec G115 -- bounded by MaxInt64 above.
	var job MaterialisationJob
	var storedJobID, assignmentID, storedPlanID, storedLeaseID, storedCredentialID uuid.UUID
	var revision, generation int64
	var claimState string
	var leaseExpiresAt time.Time
	if err := transaction.tx.QueryRow(ctx, `
		SELECT job.materialisation_job_id,job.materialisation_job_digest,job.assignment_id,job.assignment_revision,
			job.assignment_digest,job.materialisation_plan_id,job.materialisation_plan_digest,job.formula_name,
			job.bottle_tag,job.upstream_url,job.artefact_sha256,job.mirror_url,job.created_by_owner_user_id,
			job.created_at,job.valid_until,claim.lease_id,claim.lease_generation,claim.materialiser_credential_id,
			claim.state,claim.lease_expires_at
		FROM mirror_materialisation_jobs AS job
		JOIN mirror_materialisation_job_claims AS claim ON claim.materialisation_job_id=job.materialisation_job_id
		WHERE job.materialisation_job_id=$1 AND job.materialisation_job_digest=$2
		FOR UPDATE OF claim`, jobID, record.MaterialisationJobDigest).Scan(
		&storedJobID, &job.Digest, &assignmentID, &revision, &job.AssignmentDigest, &storedPlanID, &job.MaterialisationDigest,
		&job.FormulaName, &job.BottleTag, &job.UpstreamURL, &job.ArtefactSHA256, &job.MirrorURL,
		&job.CreatedByOwnerUserID, &job.CreatedAt, &job.ValidUntil, &storedLeaseID, &generation, &storedCredentialID,
		&claimState, &leaseExpiresAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		return fmt.Errorf("resolve materialisation job claim: %w: %w", err, ErrUnavailable)
	}
	// The claim read can wait beyond an otherwise matching lease or job's
	// expiry. Sample database time only after that wait, not on receipt arrival.
	now, err := store.DatabaseNow(ctx, transaction.tx)
	if err != nil {
		return ErrUnavailable
	}
	if record.RecordedAt.After(now.UTC()) || record.VerifiedAt.After(now.UTC()) || !record.VerifiedAt.Equal(record.RecordedAt) {
		return ErrInvalidInput
	}
	// AuthorizeMaterialiser holds this credential's row lock for the transaction,
	// but a lock cannot stop time-based expiry during the subsequent claim wait.
	if err := materialiserCredentialLive(ctx, transaction.tx, credentialID, now); err != nil {
		return err
	}
	if revision < 1 || generation < 1 {
		return ErrConflict
	}
	job.ID, job.AssignmentID, job.AssignmentRevision, job.MaterialisationPlanID = storedJobID.String(), assignmentID.String(), uint64(revision), storedPlanID.String() // #nosec G115 -- the scanned revision is positive above.
	record.ValidUntil = job.ValidUntil.UTC()
	// An identical receipt retried after success (a lost 201) gets the recorded
	// result. The claim lock orders it after the original, whose commit
	// completed the claim, so this precedes the active-claim and expiry checks
	// that gate only a new record. Any difference, including the credential,
	// is a conflict.
	existing, found, err := transaction.materialisationByID(ctx, recordID)
	if err != nil {
		return err
	}
	if found {
		if !sameMaterialisationInput(existing, record) {
			return ErrConflict
		}
		return nil
	}
	if claimState != "active" || storedLeaseID != leaseID || uint64(generation) != record.ClaimLeaseGeneration || // #nosec G115 -- the scanned generation is positive above.
		storedCredentialID != credentialID || !leaseExpiresAt.After(now) || !job.ValidUntil.After(now) ||
		job.MaterialisationPlanID != record.MaterialisationPlanID || job.MaterialisationDigest != record.MaterialisationDigest ||
		job.FormulaName != record.FormulaName || job.BottleTag != record.BottleTag || job.UpstreamURL != record.UpstreamURL ||
		job.ArtefactSHA256 != record.ArtefactSHA256 || job.MirrorURL != record.MirrorURL || record.UpstreamArtefactSHA256 != job.ArtefactSHA256 ||
		record.ServedURL != job.MirrorURL || record.ServedArtefactSHA256 != job.ArtefactSHA256 {
		return ErrConflict
	}
	result, err := transaction.tx.Exec(ctx, `
		INSERT INTO mirror_materialisation_records (
			materialisation_record_id,receipt_id,materialisation_job_id,materialisation_job_digest,claim_lease_id,claim_lease_generation,
			materialisation_plan_id,materialisation_plan_digest,
			formula_name,bottle_tag,artefact_sha256,mirror_url,upstream_url,upstream_artefact_sha256,
			served_url,served_artefact_sha256,verification_state,materialiser_credential_id,
			recorded_at,verified_at,valid_until
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'verified',$17,$18,$19,$20)
		ON CONFLICT DO NOTHING`,
		recordID, receiptID, jobID, record.MaterialisationJobDigest, leaseID, claimLeaseGeneration, planID, record.MaterialisationDigest, record.FormulaName, record.BottleTag,
		record.ArtefactSHA256, record.MirrorURL, record.UpstreamURL, record.UpstreamArtefactSHA256,
		record.ServedURL, record.ServedArtefactSHA256, credentialID, record.RecordedAt, record.VerifiedAt, record.ValidUntil)
	if err != nil {
		return fmt.Errorf("insert mirror materialisation: %w: %w", err, ErrUnavailable)
	}
	if result.RowsAffected() == 1 {
		updated, updateErr := transaction.tx.Exec(ctx, `UPDATE mirror_materialisation_job_claims SET state='completed',completed_at=$4
			WHERE materialisation_job_id=$1 AND lease_id=$2 AND lease_generation=$3 AND state='active'`, jobID, leaseID, claimLeaseGeneration, now.UTC())
		if updateErr != nil || updated.RowsAffected() != 1 {
			return fmt.Errorf("complete materialisation job claim: %w: %w", updateErr, ErrUnavailable)
		}
		return nil
	}
	// Nothing was inserted: another unique key (the receipt id) is taken.
	existing, found, err = transaction.materialisationByID(ctx, recordID)
	if err != nil {
		return err
	}
	if !found || !sameMaterialisationInput(existing, record) {
		return ErrConflict
	}
	return nil
}

func (transaction *postgresTransaction) materialisationByID(ctx context.Context, recordID uuid.UUID) (MaterialisationRecord, bool, error) {
	var existing MaterialisationRecord
	err := transaction.tx.QueryRow(ctx, `
		SELECT record.materialisation_record_id,record.receipt_id,record.materialisation_job_id,record.materialisation_job_digest,
			record.claim_lease_id,record.claim_lease_generation,record.materialisation_plan_id,record.materialisation_plan_digest,
			record.formula_name,record.bottle_tag,record.artefact_sha256,record.mirror_url,record.upstream_url,record.upstream_artefact_sha256,
			record.served_url,record.served_artefact_sha256,record.verification_state,record.materialiser_credential_id,
			record.recorded_at,record.verified_at,record.valid_until
		FROM mirror_materialisation_records AS record WHERE record.materialisation_record_id=$1`, recordID).Scan(
		&existing.ID, &existing.ReceiptID, &existing.MaterialisationJobID, &existing.MaterialisationJobDigest, &existing.ClaimLeaseID, &existing.ClaimLeaseGeneration, &existing.MaterialisationPlanID, &existing.MaterialisationDigest,
		&existing.FormulaName, &existing.BottleTag, &existing.ArtefactSHA256, &existing.MirrorURL,
		&existing.UpstreamURL, &existing.UpstreamArtefactSHA256, &existing.ServedURL, &existing.ServedArtefactSHA256,
		&existing.VerificationState, &existing.MaterialiserCredentialID, &existing.RecordedAt, &existing.VerifiedAt, &existing.ValidUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return MaterialisationRecord{}, false, nil
	}
	if err != nil {
		return MaterialisationRecord{}, false, fmt.Errorf("read mirror materialisation replay: %w: %w", err, ErrUnavailable)
	}
	return existing, true, nil
}

// requireMaterialiserLiveAt compares an expiry read under the credential's row
// lock with database time sampled now, after that lock.
func requireMaterialiserLiveAt(ctx context.Context, tx pgx.Tx, expiresAt time.Time) error {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if !expiresAt.After(now) {
		return ErrUnauthorized
	}
	return nil
}

// materialiserCredentialLive re-reads the credential this transaction already
// holds locked and requires it unrevoked and unexpired at now.
func materialiserCredentialLive(ctx context.Context, tx pgx.Tx, credentialID uuid.UUID, now time.Time) error {
	var live bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM mirror_materialiser_credentials AS credential
			JOIN brewmdm_instance_identity AS instance_record
			  ON instance_record.singleton AND instance_record.instance_id=credential.instance_id
			WHERE credential.credential_id=$1 AND credential.audience=$2
			  AND credential.revoked_at IS NULL AND credential.expires_at > $3
		)`, credentialID, MaterialiserAudience, now.UTC()).Scan(&live); err != nil {
		return fmt.Errorf("revalidate materialiser after lock wait: %w: %w", err, ErrUnavailable)
	}
	if !live {
		return ErrUnauthorized
	}
	return nil
}

func (transaction *postgresTransaction) AuthorizeAgent(ctx context.Context, token []byte) (AgentAuthority, error) {
	if transaction == nil || transaction.tx == nil || len(token) != 32 {
		return AgentAuthority{}, ErrUnauthorized
	}
	var instanceID, endpointID, keyID uuid.UUID
	var authorityVersion int64
	var idleExpiresAt, absoluteExpiresAt time.Time
	err := transaction.tx.QueryRow(ctx, `
		SELECT instance_record.instance_id, session_record.device_id, session_record.key_id, endpoint_record.authority_version,
			session_record.idle_expires_at, session_record.absolute_expires_at
		FROM device_sessions AS session_record
		JOIN managed_endpoints AS endpoint_record ON endpoint_record.id = session_record.device_id
		JOIN device_keys AS key_record ON key_record.id = session_record.key_id AND key_record.device_id = session_record.device_id
		JOIN brewmdm_instance_identity AS instance_record ON instance_record.singleton
		WHERE session_record.token_digest = $1
		  AND session_record.status = 'active'
		  AND endpoint_record.status = 'active'
		  AND key_record.status = 'active'
		FOR UPDATE OF session_record, endpoint_record, key_record`, token).Scan(&instanceID, &endpointID, &keyID, &authorityVersion, &idleExpiresAt, &absoluteExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentAuthority{}, ErrUnauthorized
	}
	if err != nil {
		return AgentAuthority{}, fmt.Errorf("authorize mirror artefact agent: %w: %w", err, ErrUnavailable)
	}
	if authorityVersion < 1 {
		return AgentAuthority{}, ErrUnauthorized
	}
	// A clock comparison in the locking WHERE clause runs before the lock wait:
	// PostgreSQL re-evaluates it only when the holder updated the row. Compare
	// the locked expiries with database time sampled after the lock (#232 AC4).
	now, err := store.DatabaseNow(ctx, transaction.tx)
	if err != nil {
		return AgentAuthority{}, ErrUnavailable
	}
	authority := AgentAuthority{
		InstanceID: instanceID.String(), EndpointID: endpointID.String(), KeyID: keyID.String(), AuthorityVersion: uint64(authorityVersion), // #nosec G115 -- the scanned authority version is positive above.
		SessionIdleExpiresAt: idleExpiresAt.UTC(), SessionAbsoluteExpiresAt: absoluteExpiresAt.UTC(),
	}
	if !authority.SessionLiveAt(now) {
		return AgentAuthority{}, ErrUnauthorized
	}
	return authority, nil
}

func (transaction *postgresTransaction) AdmissibleOperation(ctx context.Context, endpointID string, request AdmissionRequest) (OperationAdmission, error) {
	endpoint, endpointErr := canonicalid.Read(endpointID)
	operation, operationErr := canonicalid.Read(request.OperationID)
	if transaction == nil || transaction.tx == nil || endpointErr != nil || operationErr != nil {
		return OperationAdmission{}, ErrInvalidInput
	}
	var result OperationAdmission
	var activeKey uuid.UUID
	var authorityVersion int64
	var currentAttempt *uuid.UUID
	err := transaction.tx.QueryRow(ctx, `
		SELECT operation.expires_at,operation.command_kind,operation.package_kind,operation.package_identity,
			target.state,target.active_key_id,target.authority_version,
			target.next_eligible_at,target.current_delivery_attempt_id
		FROM operations AS operation
		JOIN operation_targets AS target ON target.operation_id=operation.id
		WHERE operation.id=$1 AND target.endpoint_id=$2
		FOR UPDATE OF target`, operation, endpoint).Scan(
		&result.OperationExpiresAt, &result.CommandKind, &result.PackageKind, &result.PackageIdentity,
		&result.TargetState, &activeKey, &authorityVersion, &result.NextEligibleAt, &currentAttempt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil || authorityVersion < 1 {
		return OperationAdmission{}, fmt.Errorf("read mirror artefact operation target: %w: %w", err, ErrUnavailable)
	}
	result.Found, result.ActiveKeyID, result.AuthorityVersion = true, activeKey.String(), uint64(authorityVersion) // #nosec G115 -- the scanned authority version is positive above.
	if currentAttempt == nil {
		return result, nil
	}
	result.CurrentDeliveryAttemptID = currentAttempt.String()
	var offerDigest []byte
	err = transaction.tx.QueryRow(ctx, `
		SELECT state,offer_digest,lease_expires_at
		FROM operation_delivery_attempts
		WHERE id=$1 AND operation_id=$2 AND endpoint_id=$3
		FOR UPDATE`, *currentAttempt, operation, endpoint).Scan(&result.AttemptState, &offerDigest, &result.LeaseExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil || len(offerDigest) != 32 {
		return OperationAdmission{}, fmt.Errorf("read mirror delivery attempt: %w: %w", err, ErrUnavailable)
	}
	result.AttemptFound, result.OfferDigest = true, base64.RawURLEncoding.EncodeToString(offerDigest)
	return result, nil
}

func (transaction *postgresTransaction) CurrentAssignment(ctx context.Context, endpointID string) (Assignment, bool, error) {
	endpoint, err := canonicalid.Read(endpointID)
	if transaction == nil || transaction.tx == nil || err != nil {
		return Assignment{}, false, ErrInvalidInput
	}
	var assignment Assignment
	var assignmentID, planID uuid.UUID
	var revision int64
	var effectiveState *string
	err = transaction.tx.QueryRow(ctx, `
		SELECT assignment.assignment_id, assignment.assignment_revision, assignment.assignment_digest,
			assignment.materialisation_plan_id, assignment.materialisation_plan_digest, state.effective_state
		FROM mirror_assignment_endpoint_state AS state
		JOIN mirror_assignments AS assignment
		  ON assignment.assignment_id = state.highest_assignment_id
		 AND assignment.assignment_revision = state.highest_assignment_revision
		 AND assignment.assignment_digest = state.highest_assignment_digest
		JOIN mirror_assignment_targets AS target
		  ON target.assignment_id = assignment.assignment_id AND target.endpoint_id = state.endpoint_id
		LEFT JOIN mirror_assignment_latest_withdrawals AS withdrawal ON withdrawal.endpoint_id = target.endpoint_id
		WHERE state.endpoint_id=$1
		  AND assignment.assignment_revision > COALESCE(withdrawal.assignment_revision, 0)
		FOR UPDATE OF state`, endpoint).Scan(&assignmentID, &revision, &assignment.Digest, &planID, &assignment.MaterialisationDigest, &effectiveState)
	if errors.Is(err, pgx.ErrNoRows) {
		return Assignment{}, false, nil
	}
	if err != nil || revision < 1 {
		return Assignment{}, false, fmt.Errorf("read current mirror assignment: %w: %w", err, ErrUnavailable)
	}
	assignment.ID, assignment.Revision, assignment.MaterialisationPlanID = assignmentID.String(), uint64(revision), planID.String() // #nosec G115 -- the scanned revision is positive above.
	if effectiveState != nil {
		assignment.EffectiveState = *effectiveState
	}
	return assignment, true, nil
}

func (transaction *postgresTransaction) FindMaterialisation(ctx context.Context, request AdmissionRequest) (MaterialisationRecord, bool, error) {
	planID, err := canonicalid.Read(request.MaterialisationPlanID)
	jobID, jobErr := canonicalid.Read(request.MaterialisationJobID)
	if transaction == nil || transaction.tx == nil || err != nil || jobErr != nil ||
		request.AssignmentRevision == 0 || request.AssignmentRevision > math.MaxInt64 {
		return MaterialisationRecord{}, false, ErrInvalidInput
	}
	assignmentRevision := int64(request.AssignmentRevision) // #nosec G115 -- bounded by MaxInt64 above.
	var record MaterialisationRecord
	err = transaction.tx.QueryRow(ctx, `
		SELECT record.materialisation_record_id,record.receipt_id,record.materialisation_job_id,record.materialisation_job_digest,
			record.claim_lease_id,record.claim_lease_generation,record.materialisation_plan_id,record.materialisation_plan_digest,
			record.formula_name,record.bottle_tag,record.artefact_sha256,record.mirror_url,record.upstream_url,record.upstream_artefact_sha256,
			record.served_url,record.served_artefact_sha256,record.verification_state,record.materialiser_credential_id,
			record.recorded_at,record.verified_at,record.valid_until
		FROM mirror_materialisation_records AS record
		JOIN mirror_materialisation_jobs AS job
		  ON job.materialisation_job_id=record.materialisation_job_id
		 AND job.materialisation_job_digest=record.materialisation_job_digest
		WHERE record.materialisation_job_id=$1 AND record.materialisation_job_digest=$2
		  AND record.materialisation_plan_id=$3 AND record.materialisation_plan_digest=$4
		  AND record.formula_name=$5 AND record.bottle_tag=$6
		  AND job.assignment_id=$7 AND job.assignment_revision=$8 AND job.assignment_digest=$9
		ORDER BY record.recorded_at DESC, record.materialisation_record_id DESC
		LIMIT 1`, jobID, request.MaterialisationJobDigest, planID, request.MaterialisationDigest, request.FormulaName, request.BottleTag,
		request.AssignmentID, assignmentRevision, request.AssignmentDigest).Scan(
		&record.ID, &record.ReceiptID, &record.MaterialisationJobID, &record.MaterialisationJobDigest, &record.ClaimLeaseID, &record.ClaimLeaseGeneration, &record.MaterialisationPlanID, &record.MaterialisationDigest,
		&record.FormulaName, &record.BottleTag, &record.ArtefactSHA256, &record.MirrorURL,
		&record.UpstreamURL, &record.UpstreamArtefactSHA256, &record.ServedURL, &record.ServedArtefactSHA256,
		&record.VerificationState, &record.MaterialiserCredentialID, &record.RecordedAt, &record.VerifiedAt, &record.ValidUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return MaterialisationRecord{}, false, nil
	}
	if err != nil {
		return MaterialisationRecord{}, false, fmt.Errorf("read mirror materialisation: %w: %w", err, ErrUnavailable)
	}
	return record, true, nil
}

// FindOfferableMaterialisation reads the newest verified, unexpired record for
// the assignment, plan, formula and bottle tag in request. The job id and
// digest are outputs here, not inputs.
func (transaction *postgresTransaction) FindOfferableMaterialisation(ctx context.Context, request AdmissionRequest) (MaterialisationRecord, bool, error) {
	planID, err := canonicalid.Read(request.MaterialisationPlanID)
	if transaction == nil || transaction.tx == nil || err != nil ||
		request.AssignmentRevision == 0 || request.AssignmentRevision > math.MaxInt64 {
		return MaterialisationRecord{}, false, ErrInvalidInput
	}
	assignmentRevision := int64(request.AssignmentRevision) // #nosec G115 -- bounded by MaxInt64 above.
	var record MaterialisationRecord
	err = transaction.tx.QueryRow(ctx, `
		SELECT record.materialisation_record_id,record.receipt_id,record.materialisation_job_id,record.materialisation_job_digest,
			record.claim_lease_id,record.claim_lease_generation,record.materialisation_plan_id,record.materialisation_plan_digest,
			record.formula_name,record.bottle_tag,record.artefact_sha256,record.mirror_url,record.upstream_url,record.upstream_artefact_sha256,
			record.served_url,record.served_artefact_sha256,record.verification_state,record.materialiser_credential_id,
			record.recorded_at,record.verified_at,record.valid_until
		FROM mirror_materialisation_records AS record
		JOIN mirror_materialisation_jobs AS job
		  ON job.materialisation_job_id=record.materialisation_job_id
		 AND job.materialisation_job_digest=record.materialisation_job_digest
		WHERE record.materialisation_plan_id=$1 AND record.materialisation_plan_digest=$2
		  AND record.formula_name=$3 AND record.bottle_tag=$4
		  AND job.assignment_id=$5 AND job.assignment_revision=$6 AND job.assignment_digest=$7
		  AND record.verification_state='verified' AND record.valid_until>clock_timestamp()
		ORDER BY record.recorded_at DESC, record.materialisation_record_id DESC
		LIMIT 1`, planID, request.MaterialisationDigest, request.FormulaName, request.BottleTag,
		request.AssignmentID, assignmentRevision, request.AssignmentDigest).Scan(
		&record.ID, &record.ReceiptID, &record.MaterialisationJobID, &record.MaterialisationJobDigest, &record.ClaimLeaseID, &record.ClaimLeaseGeneration, &record.MaterialisationPlanID, &record.MaterialisationDigest,
		&record.FormulaName, &record.BottleTag, &record.ArtefactSHA256, &record.MirrorURL,
		&record.UpstreamURL, &record.UpstreamArtefactSHA256, &record.ServedURL, &record.ServedArtefactSHA256,
		&record.VerificationState, &record.MaterialiserCredentialID, &record.RecordedAt, &record.VerifiedAt, &record.ValidUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return MaterialisationRecord{}, false, nil
	}
	if err != nil {
		return MaterialisationRecord{}, false, fmt.Errorf("read offerable mirror materialisation: %w: %w", err, ErrUnavailable)
	}
	return record, true, nil
}

func (transaction *postgresTransaction) DatabaseNow(ctx context.Context) (time.Time, error) {
	if transaction == nil || transaction.tx == nil {
		return time.Time{}, ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, transaction.tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return now.UTC(), nil
}

func (transaction *postgresTransaction) LockPolicyState(ctx context.Context) error {
	if _, err := policydb.New(transaction.tx).LockPolicyState(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

// GrantSigningEpoch is the key the Mac checks its grants with, which is the key
// it holds and not always the newest one.
func (transaction *postgresTransaction) GrantSigningEpoch(ctx context.Context, endpointID string) (int64, error) {
	id, err := canonicalid.Read(endpointID)
	if err != nil {
		return 0, ErrUnavailable
	}
	epoch, err := policydb.New(transaction.tx).GetPolicyDeviceSigningEpoch(ctx, pgtype.UUID{Bytes: id, Valid: true})
	if err != nil || epoch <= 0 {
		return 0, ErrUnavailable
	}
	return epoch, nil
}

func (transaction *postgresTransaction) SignAdmissionGrant(ctx context.Context, epoch int64, grant protocol.HomebrewMirrorArtefactAdmissionGrantV1) (string, error) {
	if transaction.signer == nil {
		return "", ErrUnavailable
	}
	return transaction.signer.SignMirrorAdmissionGrant(ctx, transaction.tx, epoch, grant)
}

func (transaction *postgresTransaction) LockAdmissionHistory(ctx context.Context) error {
	if transaction == nil || transaction.tx == nil {
		return ErrUnavailable
	}
	// ROW EXCLUSIVE is the lock INSERT would otherwise take later. Concurrent
	// admissions may hold it together, and the existing INSERT grant permits it.
	if _, err := transaction.tx.Exec(ctx, `LOCK TABLE mirror_artefact_admission_decisions IN ROW EXCLUSIVE MODE`); err != nil {
		return fmt.Errorf("lock mirror artefact admission history: %w: %w", err, ErrUnavailable)
	}
	return nil
}

func (transaction *postgresTransaction) RememberAdmission(ctx context.Context, decision AdmissionDecision) error {
	endpointID, endpointErr := canonicalid.Read(decision.EndpointID)
	operationID, operationErr := canonicalid.Read(decision.Request.OperationID)
	attemptID, attemptErr := canonicalid.Read(decision.Request.DeliveryAttemptID)
	assignmentID, assignmentErr := canonicalid.Read(decision.Request.AssignmentID)
	keyID, keyErr := canonicalid.Read(decision.ActiveKeyID)
	jobID, jobErr := canonicalid.Read(decision.Request.MaterialisationJobID)
	planID, planErr := canonicalid.Read(decision.Request.MaterialisationPlanID)
	offerDigest, offerErr := decodeDigest43(decision.Request.OfferDigest)
	if transaction == nil || transaction.tx == nil || endpointErr != nil || operationErr != nil || attemptErr != nil || assignmentErr != nil || keyErr != nil || jobErr != nil || planErr != nil || offerErr != nil ||
		endpointID.String() != decision.EndpointID || operationID.String() != decision.Request.OperationID || attemptID.String() != decision.Request.DeliveryAttemptID || assignmentID.String() != decision.Request.AssignmentID || keyID.String() != decision.ActiveKeyID || jobID.String() != decision.Request.MaterialisationJobID || planID.String() != decision.Request.MaterialisationPlanID ||
		decision.Request.AssignmentRevision == 0 || decision.Request.AssignmentRevision > math.MaxInt64 || decision.AuthorityVersion == 0 || decision.AuthorityVersion > math.MaxInt64 || decision.DecidedAt.IsZero() {
		return ErrInvalidInput
	}
	assignmentRevision := int64(decision.Request.AssignmentRevision) // #nosec G115 -- bounded by MaxInt64 above.
	authorityVersion := int64(decision.AuthorityVersion)             // #nosec G115 -- bounded by MaxInt64 above.
	id := uuid.New()
	var epoch *int64
	var issuedAt, expiresAt *time.Time
	var digest []byte
	if grant := decision.Grant; grant != nil {
		id = grant.ID
		epoch = &grant.SigningKeyEpoch
		issuedAt, expiresAt = &grant.IssuedAt, &grant.ExpiresAt
		digest = grant.Digest[:]
	}
	// A retry is a fresh evaluation of current authority, never a replay of an old decision.
	_, err := transaction.tx.Exec(ctx, `
		INSERT INTO mirror_artefact_admission_decisions (
			endpoint_id,operation_id,delivery_attempt_id,offer_digest,assignment_id,assignment_revision,assignment_digest,
			authority_version,active_key_id,materialisation_job_id,materialisation_job_digest,materialisation_plan_id,materialisation_plan_digest,formula_name,bottle_tag,
			artefact_sha256,mirror_url,decision,reason,decided_at,admission_decision_id,
			grant_signing_key_epoch,grant_issued_at,grant_expires_at,grant_digest
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)`,
		endpointID, operationID, attemptID, offerDigest, assignmentID, assignmentRevision, decision.Request.AssignmentDigest,
		authorityVersion, keyID, jobID, decision.Request.MaterialisationJobDigest, planID, decision.Request.MaterialisationDigest, decision.Request.FormulaName, decision.Request.BottleTag,
		decision.Request.ArtefactSHA256, decision.Request.MirrorURL, decision.Decision, decision.Reason, decision.DecidedAt.UTC(), id, epoch, issuedAt, expiresAt, digest)
	if err != nil {
		return fmt.Errorf("insert mirror artefact admission: %w: %w", err, ErrUnavailable)
	}
	return nil
}

func decodeDigest43(value string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrInvalidInput
	}
	return decoded, nil
}

func sameMaterialisationInput(existing, requested MaterialisationRecord) bool {
	return existing.ID == requested.ID && existing.ReceiptID == requested.ReceiptID && existing.MaterialisationJobID == requested.MaterialisationJobID && existing.MaterialisationJobDigest == requested.MaterialisationJobDigest &&
		existing.ClaimLeaseID == requested.ClaimLeaseID && existing.ClaimLeaseGeneration == requested.ClaimLeaseGeneration && existing.MaterialisationPlanID == requested.MaterialisationPlanID && existing.MaterialisationDigest == requested.MaterialisationDigest &&
		existing.FormulaName == requested.FormulaName && existing.BottleTag == requested.BottleTag && existing.ArtefactSHA256 == requested.ArtefactSHA256 && existing.MirrorURL == requested.MirrorURL &&
		existing.UpstreamURL == requested.UpstreamURL && existing.UpstreamArtefactSHA256 == requested.UpstreamArtefactSHA256 && existing.ServedURL == requested.ServedURL && existing.ServedArtefactSHA256 == requested.ServedArtefactSHA256 &&
		existing.MaterialiserCredentialID == requested.MaterialiserCredentialID && existing.ValidUntil.Equal(requested.ValidUntil.UTC())
}
