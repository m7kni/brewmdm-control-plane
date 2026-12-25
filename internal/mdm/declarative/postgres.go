package declarative

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// targetLockTimeout bounds each lock wait of a device request that takes the
// target mutation scope; past it PostgreSQL answers lockNotAvailable.
const (
	targetLockTimeout = "SET LOCAL lock_timeout = '2s'"
	lockNotAvailable  = "55P03"
	// A protected read may spend the existing lock budget only once, not
	// separately on each lock in the prefix. The bound includes commit.
	protectedReadBudget = 2 * time.Second
)

// PostgresEngine is the DDM engine backed solely by the generated mdmdb
// store. It has no HTTP or check-in authentication responsibility.
type PostgresEngine struct {
	*service
	pool                       *pgxpool.Pool
	customPredicatesEnabled    bool
	statusSubscriptionsEnabled bool
	assetOrigin                string
	hostedAssetCipher          *brewcrypto.HostedAssetCipher
	optionalPackage            OptionalPackageMaterialiser
	deadlineAuthorization      *deadlineAuthorization
	protectedCustody           ProtectedValueCustody
	variableEmailOpener        configvariable.EmailOpener
	privateBetaReader          PrivateBetaMaterialReader
	profileStatusObserver      func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, StatusProjection) error
	c2StatusObserver           func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, *StatusReceipt) error
}

// WithStatusSubscriptionsEnabled is an initialization-only process option.
// Constructors remain default-off; callers must not derive it from requests.
func (engine *PostgresEngine) WithStatusSubscriptionsEnabled(enabled bool) *PostgresEngine {
	engine.statusSubscriptionsEnabled = enabled
	return engine
}

// WithProfileStatusObserver binds profile reconciliation to a newly accepted
// authenticated report transaction. Replayed reports never invoke the observer.
func (engine *PostgresEngine) WithProfileStatusObserver(observer func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, StatusProjection) error) *PostgresEngine {
	engine.profileStatusObserver = observer
	return engine
}

// WithC2StatusObserver is initialization-only wiring. The receipt retains the
// actual INSERT classification, unlike the global last-applied projection hook.
func (engine *PostgresEngine) WithC2StatusObserver(observer func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, *StatusReceipt) error) *PostgresEngine {
	engine.c2StatusObserver = observer
	return engine
}

// WithProtectedValueCustody is initialization-only wiring: without it a relay
// with protected values is neither saved nor served.
func (engine *PostgresEngine) WithProtectedValueCustody(custody ProtectedValueCustody) *PostgresEngine {
	engine.protectedCustody = custody
	return engine
}

// WithVariableEmailOpener binds verified directory contact custody before use.
func (engine *PostgresEngine) WithVariableEmailOpener(opener configvariable.EmailOpener) *PostgresEngine {
	engine.variableEmailOpener = opener
	return engine
}

// WithHostedAssetCipher sets credential write custody before use.
func (engine *PostgresEngine) WithHostedAssetCipher(cipher *brewcrypto.HostedAssetCipher) *PostgresEngine {
	engine.hostedAssetCipher = cipher
	return engine
}

func NewPostgresEngine(pool *pgxpool.Pool, customPredicatesEnabled bool, assetOrigins ...string) *PostgresEngine {
	if pool == nil {
		return nil
	}
	assetOrigin := ""
	if len(assetOrigins) == 1 {
		assetOrigin = assetOrigins[0]
	}
	engine := &PostgresEngine{pool: pool, customPredicatesEnabled: customPredicatesEnabled, assetOrigin: assetOrigin}
	engine.service = newService(engine)
	return engine
}

func (engine *PostgresEngine) manifest(ctx context.Context, enrolmentID uuid.UUID, served bool) (storedManifest, error) {
	if engine == nil || engine.pool == nil {
		return storedManifest{}, errors.New("declarative store is unavailable")
	}
	// Concurrent served reads can conflict while attaching a withdrawal
	// witness, and any read can conflict while refreshing the manifest. Retry
	// the entire transaction with a fresh snapshot, including the manifest
	// read, and never expose a manifest from an aborted attempt.
	const maximumAttempts = 3
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return storedManifest{}, err
		}
		manifest, stale, generation, err := engine.manifestAttempt(ctx, enrolmentID, served)
		if err == nil && stale {
			err = engine.recordMissedEvaluation(ctx, enrolmentID, generation)
		}
		if err == nil {
			return manifest, nil
		}
		var postgresErr *pgconn.PgError
		if attempt >= maximumAttempts || !errors.As(err, &postgresErr) || postgresErr.Code != "40001" {
			return storedManifest{}, err
		}
	}
}

// manifestAttempt also reports whether the manifest is stale: it no longer
// matches the evaluation, and the refresh was given up.
func (engine *PostgresEngine) manifestAttempt(ctx context.Context, enrolmentID uuid.UUID, served bool) (storedManifest, bool, pgtype.UUID, error) {
	var manifest storedManifest
	var generation pgtype.UUID
	stale := false
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if served {
			if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolmentID}}); err != nil {
				return err
			}
		}
		queries := mdmdb.New(engine.pool).WithTx(tx)
		row, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, pgconv.ZeroToNullUUID(enrolmentID))
		if err != nil {
			return err
		}
		// The target can change without a declaration write: an upgrade seen in
		// a status report, a command reply or Authenticate, a supervision
		// change, a newer pinned schema. A stored manifest that no longer
		// matches the evaluation is recomputed before the device sees it. With
		// nothing to judge against, the last evaluated manifest stands.
		current, err := currentManifest(ctx, queries, pgconv.ZeroToNullUUID(enrolmentID))
		if err != nil && !errors.Is(err, errEligibilityUnavailable) {
			return err
		}
		if err == nil && current.DeclarationsToken != row.DeclarationsToken {
			refreshed, err := engine.refreshManifest(ctx, tx, enrolmentID, !served)
			if err != nil {
				return err
			}
			stale = !refreshed
			if stale {
				pending, err := queries.GetMDMAutomaticDeclarativeSync(ctx, pgconv.ZeroToNullUUID(enrolmentID))
				if err != nil {
					return err
				}
				generation = pending.AuthenticationGeneration
			}
			if row, err = queries.GetMDMEnrolmentDeclarationManifest(ctx, pgconv.ZeroToNullUUID(enrolmentID)); err != nil {
				return err
			}
		}
		manifest = storedManifest{declarationsToken: row.DeclarationsToken, manifest: append([]byte(nil), row.Manifest...), generation: row.ManifestGeneration}
		if served {
			digest := sha256.Sum256(manifest.manifest)
			// A withdrawal witness is attached only to the exact pending action
			// which owns this manifest generation, token and digest. Ordinary
			// declaration fetches leave no profile-routing row.
			_, err = tx.Exec(ctx, `WITH candidate AS (
SELECT action.id action_id,assignment.id assignment_id,assignment.enrolment_id,assignment.generation,enrolment.device_channel_id
FROM mdm_profile_route_actions action
JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id
JOIN mdm_enrolments enrolment ON enrolment.id=assignment.enrolment_id
WHERE assignment.enrolment_id=$1 AND action.action='withdrawal_sync' AND action.state='pending'
	AND action.generation=assignment.generation AND enrolment.user_channel_id IS NULL
	AND action.manifest_witness_id IS NULL
  AND action.withdrawal_manifest_generation=$2 AND action.withdrawal_declarations_token=$3
  AND action.withdrawal_manifest_digest=$4
ORDER BY action.created_at FOR UPDATE OF action
), inserted AS (
INSERT INTO mdm_profile_manifest_witnesses(id,enrolment_id,device_channel_id,assignment_id,action_id,generation,manifest_generation,declarations_token,manifest_digest,served_at)
SELECT gen_random_uuid(),enrolment_id,device_channel_id,assignment_id,action_id,generation,$2,$3,$4,clock_timestamp() FROM candidate
ON CONFLICT (action_id) DO NOTHING RETURNING id,action_id
)
UPDATE mdm_profile_route_actions action SET manifest_witness_id=inserted.id,updated_at=clock_timestamp()
FROM inserted WHERE action.id=inserted.action_id`, enrolmentID, manifest.generation, manifest.declarationsToken, digest[:])
			if err != nil {
				return err
			}
		}
		return nil
	})
	return manifest, stale, generation, err
}

// recordMissedEvaluation records that a device was answered from a stale
// manifest. The next write or sweep that evaluates the manifest settles the
// record by asking the device to synchronise again (settleMissedEvaluation).
// The record takes no part of the target scope, so the mutator the refresh
// waited for does not normally block it. Within the same bound it is written or
// the read fails, and the device retries a failed read itself: an unrecorded
// stale answer would be the last the device asks for.
func (engine *PostgresEngine) recordMissedEvaluation(ctx context.Context, enrolmentID uuid.UUID, generation pgtype.UUID) error {
	return storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, targetLockTimeout); err != nil {
			return err
		}
		n, err := mdmdb.New(tx).MarkMDMDeclarationManifestStaleAnswer(ctx, mdmdb.MarkMDMDeclarationManifestStaleAnswerParams{EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), AuthenticationGeneration: generation})
		if err != nil {
			return err
		}
		if n != 1 {
			return errors.New("stale manifest answer could not be attributed to its authentication generation")
		}
		return nil
	})
}

// currentManifest is the manifest a device read would be served now.
func currentManifest(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID) (Manifest, error) {
	basis, err := readServedEligibility(ctx, queries, enrolmentID)
	if err != nil {
		return Manifest{}, err
	}
	eligible, err := eligibleRows(ctx, queries, enrolmentID, basis)
	if err != nil {
		return Manifest{}, err
	}
	return manifestFromRows(eligible)
}

// refreshManifest recomputes the stored manifest for a device read. A caller
// that does not hold the target mutation scope has it taken here, under the
// bound status ingest uses. Past that bound the stored manifest is left as it
// is, and false is returned. The device that reads a refreshed manifest needs no
// further synchronisation, so a missed evaluation is cleared without one.
func (engine *PostgresEngine) refreshManifest(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, takeScope bool) (bool, error) {
	store := func(queries *mdmdb.Queries) error {
		if err := storeManifest(ctx, queries, pgconv.ZeroToNullUUID(enrolmentID), engine.statusSubscriptionsEnabled); err != nil {
			return err
		}
		if _, err := clearMissedEvaluation(ctx, queries, pgconv.ZeroToNullUUID(enrolmentID)); err != nil {
			return err
		}
		return queries.ObserveMDMAutomaticDeclarativeSync(ctx, pgconv.ZeroToNullUUID(enrolmentID))
	}
	if !takeScope {
		err := store(mdmdb.New(engine.pool).WithTx(tx))
		return err == nil, err
	}
	// The savepoint keeps a timed-out read usable, and rolling back to it
	// releases whatever part of the scope was already taken.
	nested, err := tx.Begin(ctx)
	if err != nil {
		return false, err
	}
	refresh := func() error {
		if _, err := nested.Exec(ctx, targetLockTimeout); err != nil {
			return err
		}
		if _, err := mdmboundary.LockTargetMutationScope(ctx, nested, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolmentID}}); err != nil {
			return err
		}
		return store(mdmdb.New(engine.pool).WithTx(nested))
	}
	if err := refresh(); err != nil {
		var postgresErr *pgconn.PgError
		if errors.As(err, &postgresErr) && postgresErr.Code == lockNotAvailable {
			return false, nested.Rollback(ctx)
		}
		return false, err
	}
	err = nested.Commit(ctx)
	return err == nil, err
}

func (engine *PostgresEngine) payload(ctx context.Context, request Request, class, identifier string) (Response, error) {
	response, err := engine.payloadResponse(ctx, request, class, identifier)
	if evidence := response.dispatch; err == nil && request.DeferDispatch != nil && request.AuthenticationGeneration != uuid.Nil && len(request.SignerCertificateDER) != 0 && evidence.assignmentID.Valid && evidence.revisionID.Valid {
		enrolment, channel, generation := request.EnrolmentID, request.Channel.DeviceChannelID, request.AuthenticationGeneration
		request.DeferDispatch(func(ctx context.Context) {
			engine.recordDispatch(ctx, evidence, enrolment, channel, generation)
		})
	}
	response.dispatch = declarationDispatch{}
	return response, err
}

func (engine *PostgresEngine) payloadResponse(ctx context.Context, request Request, class, identifier string) (Response, error) {
	if engine == nil || engine.pool == nil {
		return Response{}, errors.New("declarative store is unavailable")
	}
	var selected assignedDeclaration
	var protected bool
	var privateBetaToken string
	var customType string
	var appReferences bool
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		row, err := servedRow(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(request.EnrolmentID), identifier)
		if errors.Is(err, errPrivateBetaDeclaration) && class == row.DeclarationClass {
			privateBetaToken = row.ServerToken
			return nil
		}
		if err != nil {
			return err
		}
		if row.DeclarationClass != class {
			return ErrDeclarationNotFound
		}
		if row.DeclarationType == managedAppDeclarationType && strings.HasPrefix(row.Identifier, ManagedAppPrefix) {
			var app map[string]json.RawMessage
			if json.Unmarshal(row.Payload, &app) != nil {
				return ErrDeclarationNotFound
			}
			if _, appReferences = app["AppConfig"]; appReferences {
				return nil
			}
		}
		if row.DeclarationType == protectedRelayType {
			relay, err := decodeUseNumber(row.Payload)
			if err != nil {
				return &protectedServeError{identifier: identifier, permanent: true}
			}
			// Any reference requires the locked path, including a malformed one.
			// The ordinary reader never opens or returns a reference.
			if protected = holdsReferenceText(relay); protected {
				return nil
			}
		}
		var body []byte
		if row.DeclarationType == optionalPackageType {
			body, err = engine.optionalPackagePayload(ctx, tx, request, row.GetMDMDeclarativeManifestRow)
		} else {
			body, err = engine.renderOrdinaryDeclaration(ctx, tx, request, row, nil)
		}
		if errors.Is(err, errNeedsDeclarationVariableFence) {
			customType = row.DeclarationType
			return nil
		}
		if err != nil {
			return err
		}
		selected = row
		selected.Payload = body
		return nil
	})
	if err != nil {
		return Response{}, err
	}
	if appReferences {
		return engine.managedAppReferenceItem(ctx, request, identifier)
	}
	if privateBetaToken != "" {
		return engine.privateBetaPayload(ctx, request, class, identifier, privateBetaToken)
	}
	if protected {
		return engine.protectedPayload(ctx, request, class, identifier)
	}
	if customType != "" {
		return engine.ordinaryCustomPayload(ctx, request, class, identifier, customType)
	}
	return encodeAssignedDeclaration(selected, selected.Payload, class)
}

func (engine *PostgresEngine) renderOrdinaryDeclaration(ctx context.Context, tx pgx.Tx, request Request, row assignedDeclaration, fence *declarationVariableFence) ([]byte, error) {
	// Keep the published assignment intact. Neither half of an Apps and
	// Books pair may be fetched while another provider holds the title.
	if strings.HasPrefix(row.Identifier, ManagedAppPrefix) {
		var held bool
		err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_apps_books_installs i JOIN mdm_apps_books_asset_bundles b USING (adam_id)
 JOIN mdm_declarations d ON d.id=i.declaration_id
 WHERE i.enrolment_id=$1 AND d.identifier=$2 AND EXISTS (`+observation.LivePatcherTitleClaimsSQL+`
 AND claim.enrolment_id=i.enrolment_id AND lower(item.target_bundle_identifier)=lower(b.bundle_identifier)))`, request.EnrolmentID, strings.TrimSuffix(row.Identifier, ".activation")).Scan(&held)
		if err != nil {
			return nil, err
		}
		if held {
			return nil, ErrDeclarationNotFound
		}
		if row.DeclarationType == managedAppDeclarationType {
			// A roster or asset edit can race the maintenance sweep. Never
			// send stale bindings or substitute a new payload under an old
			// token. App identifiers are literal, not variable templates.
			var app map[string]json.RawMessage
			if json.Unmarshal(row.Payload, &app) != nil {
				return nil, ErrDeclarationNotFound
			}
			if _, present := app["AppConfig"]; present {
				return row.Payload, nil
			}
		}
	}
	if row.DeclarationType == dataAssetType {
		templated, err := dataAssetHasTemplateMarker(ctx, tx, row.Payload)
		if err != nil {
			return nil, err
		}
		if templated {
			return nil, errDeclarationVariableUnresolved
		}
	}
	return engine.renderDeclarationVariables(ctx, tx, request, row.Payload, nil, fence)
}

func (engine *PostgresEngine) ordinaryCustomPayload(ctx context.Context, request Request, class, identifier, kind string) (Response, error) {
	return engine.withDeclarationVariableFence(ctx, request, false, func(ctx context.Context, tx pgx.Tx, queries *mdmdb.Queries, fence *declarationVariableFence) (Response, error) {
		row, err := servedRow(ctx, queries, pgconv.ZeroToNullUUID(request.EnrolmentID), identifier)
		if errors.Is(err, errPrivateBetaDeclaration) {
			return Response{}, ErrDeclarationNotFound
		}
		if err != nil {
			return Response{}, err
		}
		if row.DeclarationClass != class || row.DeclarationType != kind || row.DeclarationType == optionalPackageType {
			return Response{}, ErrDeclarationNotFound
		}
		if row.DeclarationType == protectedRelayType {
			relay, err := decodeUseNumber(row.Payload)
			if err != nil || holdsReferenceText(relay) {
				return Response{}, ErrDeclarationNotFound
			}
		}
		body, err := engine.renderOrdinaryDeclaration(ctx, tx, request, row, fence)
		if err != nil {
			return Response{}, err
		}
		defer clear(body)
		return encodeAssignedDeclaration(row, body, class)
	})
}

func (engine *PostgresEngine) protectedPayload(ctx context.Context, request Request, class, identifier string) (Response, error) {
	return engine.withDeclarationVariableFence(ctx, request, true, func(ctx context.Context, tx pgx.Tx, queries *mdmdb.Queries, fence *declarationVariableFence) (Response, error) {
		row, err := servedRow(ctx, queries, pgconv.ZeroToNullUUID(request.EnrolmentID), identifier)
		if err != nil {
			return Response{}, err
		}
		if row.DeclarationClass != class || row.DeclarationType != protectedRelayType {
			return Response{}, ErrDeclarationNotFound
		}
		if !hasProtectedHeaders(row.DeclarationType, row.Payload) {
			// A previously protected hint never falls back to ordinary data.
			return Response{}, &protectedServeError{identifier: identifier, permanent: true}
		}
		// Never substitute a successor for an admitted generation. Direct
		// callers without admission can still render non-custom variables;
		// custom lookups require the original non-nil admission in the fence.
		templatedRequest := request
		if request.AuthenticationGeneration == uuid.Nil && request.DeferDispatch == nil {
			templatedRequest.AuthenticationGeneration = fence.live
		}
		templated, err := engine.renderDeclarationVariables(ctx, tx, templatedRequest, row.Payload, isProtectedReference, fence)
		if err != nil {
			return Response{}, err
		}
		defer clear(templated)
		body, err := resolveProtected(ctx, tx, engine.protectedCustody, row.DeclarationType, row.Identifier, templated)
		if err != nil {
			return Response{}, err
		}
		defer clear(body)
		return encodeAssignedDeclaration(row, body, class)
	})
}

// withLockedDeclarationSigner is the issued-identity, sole-association path
// for private beta. Its transaction and signer checks are also used by DDM
// variable delivery, which may supply a final publication confirmation.
func (engine *PostgresEngine) withLockedDeclarationSigner(ctx context.Context, request Request, before func(context.Context, pgx.Tx) error, read func(context.Context, pgx.Tx, *mdmdb.Queries, uuid.UUID) (Response, error)) (Response, error) {
	signer, err := declarationReadSigner(request, true, false)
	if err != nil {
		return Response{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, protectedReadBudget)
	defer cancel()
	return engine.lockedDeclarationAttempt(ctx, request, signer, true, before, read, nil)
}

type declarationSigner struct {
	certificate *x509.Certificate
	params      mdmdb.GetMDMDeclarationStatusSignerParams
}

func declarationReadSigner(request Request, requireIssued, unsigned bool) (declarationSigner, error) {
	if unsigned {
		return declarationSigner{}, nil
	}
	der := append([]byte(nil), request.SignerCertificateDER...)
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return declarationSigner{}, ErrDeclarationNotFound
	}
	digest := sha256.Sum256(der)
	channel := request.Channel
	return declarationSigner{certificate, mdmdb.GetMDMDeclarationStatusSignerParams{
		EnrolmentID: pgconv.ZeroToNullUUID(request.EnrolmentID), NormalisedID: channel.NormalisedID, DeviceChannelID: channel.DeviceChannelID,
		UserChannelID: pgtype.Text{String: channel.UserChannelID, Valid: channel.UserChannelID != ""}, EnrolmentType: channel.Type,
		CertificateSha256: digest[:], CertificateDer: der, RequireIssuedIdentity: requireIssued,
	}}, nil
}

// lockedDeclarationAttempt owns the entire read-committed decision. If supplied,
// confirm is the last SQL statement before commit. No failed attempt returns bytes.
func (engine *PostgresEngine) lockedDeclarationAttempt(ctx context.Context, request Request, signer declarationSigner, requireSoleAssociation bool, before func(context.Context, pgx.Tx) error, read func(context.Context, pgx.Tx, *mdmdb.Queries, uuid.UUID) (Response, error), confirm func(context.Context, pgx.Tx) error) (Response, error) {
	var response Response
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, targetLockTimeout); err != nil {
			return err
		}
		if before != nil {
			if err := before(ctx, tx); err != nil {
				return err
			}
		}
		plan := mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{request.EnrolmentID}, RequireIssuedIdentity: signer.params.RequireIssuedIdentity}
		if signer.certificate != nil {
			plan.CertificateSHA256 = [][]byte{signer.params.CertificateSha256}
		}
		if _, err := mdmboundary.LockTargetMutationScope(ctx, tx, plan); err != nil {
			if errors.Is(err, mdmboundary.ErrEnrolmentRetired) || errors.Is(err, pgx.ErrNoRows) {
				return ErrDeclarationNotFound
			}
			return err
		}
		queries := mdmdb.New(tx)
		if requireSoleAssociation {
			var soleAssociation bool
			if err := tx.QueryRow(ctx, `SELECT count(*) = 1 FROM mdm_certificate_auth_associations WHERE device_channel_id=$1`, request.Channel.DeviceChannelID).Scan(&soleAssociation); err != nil {
				return err
			}
			if !soleAssociation {
				return ErrDeclarationNotFound
			}
		}
		checkSigner := func() error {
			if signer.certificate == nil {
				return nil
			}
			if _, err := queries.GetMDMDeclarationStatusSigner(ctx, signer.params); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrDeclarationNotFound
				}
				return err
			}
			now := engine.now()
			if now.Before(signer.certificate.NotBefore) || !now.Before(signer.certificate.NotAfter) {
				return ErrDeclarationNotFound
			}
			return nil
		}
		if err := checkSigner(); err != nil {
			return err
		}
		generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, request.Channel.DeviceChannelID)
		if err != nil {
			return err
		}
		if !generation.Valid || uuid.UUID(generation.Bytes) == uuid.Nil {
			return ErrDeclarationNotFound
		}
		response, err = read(ctx, tx, queries, uuid.UUID(generation.Bytes))
		if err != nil {
			return err
		}
		if err := checkSigner(); err != nil {
			return err
		}
		if confirm != nil {
			return confirm(ctx, tx)
		}
		return nil
	})
	if err != nil {
		clear(response.Body)
		return Response{}, err
	}
	return response, nil
}

// servedRow returns the current revision of one assigned declaration if the
// enrolment may be served it now. A withheld one is as absent as a withdrawn
// one, whatever manifest the device last read. When eligibility cannot be
// judged, only the exact revision the last evaluated manifest lists is served,
// so a missing observation neither removes nor adds a declaration. While only
// the client's capabilities are unknown, Apple's support rules still withhold a
// listed revision.
//
// Simple activations and Platform SSO depend on other assignments. Other
// declarations usually need only their chain partner to judge eligibility.
func servedRow(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, identifier string) (assignedDeclaration, error) {
	if identifier == serverCapabilitiesIdentifier {
		row, err := servedServerCapabilities(ctx, queries, enrolmentID)
		return assignedDeclaration{GetMDMDeclarativeManifestRow: row}, err
	}
	requested, err := assignedRow(ctx, queries, enrolmentID, identifier)
	if errors.Is(err, ErrDeclarationNotFound) && strings.HasSuffix(identifier, iosUpdateActivationSuffix) {
		config, lookupErr := storedAssignedRow(ctx, queries, enrolmentID, strings.TrimSuffix(identifier, iosUpdateActivationSuffix))
		if lookupErr == nil && betaConfiguration(config.GetMDMDeclarativeManifestRow) {
			return servedBetaPair(ctx, queries, enrolmentID, config, true)
		}
	}
	if err != nil {
		return assignedDeclaration{}, err
	}
	if requested.DeclarationType == "com.apple.configuration.siri.settings" {
		// An old listing must never release withdrawn keys, even while the
		// device target cannot be resolved.
		payload, err := decodeDeclarationPayload(requested.Payload)
		_, notes := payload["AllowAutomaticNotes"]
		_, rewind := payload["AllowLiveRewind"]
		if err != nil || notes || rewind {
			return assignedDeclaration{}, ErrDeclarationNotFound
		}
	}
	if requested.DeclarationType == betaProgrammeDeclarationType {
		// A retained manifest can keep an evaluated revision in service, but
		// cannot authorise release of an organisational beta credential.
		payload, err := decodeDeclarationPayload(requested.Payload)
		if err != nil || inlineBetaProgramme(requested.DeclarationType, payload) {
			return assignedDeclaration{}, ErrDeclarationNotFound
		}
		if hasPrivateBetaMaterial(requested.DeclarationType, payload) {
			return requested, errPrivateBetaDeclaration
		}
		if betaConfiguration(requested.GetMDMDeclarativeManifestRow) {
			return servedBetaPair(ctx, queries, enrolmentID, requested, false)
		}
	}
	rows := []mdmdb.GetMDMDeclarativeManifestRow{requested.GetMDMDeclarativeManifestRow}
	basis, err := readEligibility(ctx, queries, enrolmentID)
	basis.anyCapability = !basis.capabilities.Known
	served := false
	if err == nil {
		partner, _, chained := chainPartner(requested.DeclarationType, identifier)
		if chained && partner != identifier {
			row, err := assignedRow(ctx, queries, enrolmentID, partner)
			if err == nil {
				rows = append(rows, row.GetMDMDeclarativeManifestRow)
			} else if !errors.Is(err, ErrDeclarationNotFound) {
				return assignedDeclaration{}, err
			}
		}
		eligible, judgeErr := basis.judge(rows)
		needsPeers := requested.DeclarationType == extensibleSSOType || requested.DeclarationType == "com.apple.activation.simple" && !chained
		if needsPeers || judgeErr != nil || !hasIdentifier(eligible, identifier) {
			eligible, err = eligibleRows(ctx, queries, enrolmentID, basis)
		}
		served = err == nil && hasIdentifier(eligible, identifier)
	}
	unavailable := errors.Is(err, errEligibilityUnavailable)
	if err != nil && !unavailable {
		return assignedDeclaration{}, err
	}
	if unavailable || served && basis.anyCapability {
		if served, err = storedManifestLists(ctx, queries, enrolmentID, requested.GetMDMDeclarativeManifestRow); err != nil {
			return assignedDeclaration{}, err
		}
	}
	if !served {
		return assignedDeclaration{}, ErrDeclarationNotFound
	}
	return requested, nil
}

func assignedRow(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, identifier string) (assignedDeclaration, error) {
	if source, activation := strings.CutSuffix(identifier, iosUpdateActivationSuffix); activation && latestUpdateSource(source) {
		config, err := storedAssignedRow(ctx, queries, enrolmentID, source)
		if err != nil {
			return assignedDeclaration{}, err
		}
		if row, ok := latestUpdateActivation(config.GetMDMDeclarativeManifestRow); ok {
			return assignedDeclaration{GetMDMDeclarativeManifestRow: row}, nil
		}
		return assignedDeclaration{}, ErrDeclarationNotFound
	}
	return storedAssignedRow(ctx, queries, enrolmentID, identifier)
}

func storedAssignedRow(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, identifier string) (assignedDeclaration, error) {
	row, err := queries.GetMDMDeclarationPayload(ctx, mdmdb.GetMDMDeclarationPayloadParams{EnrolmentID: enrolmentID, Identifier: identifier})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && reservedServerCapabilities(row.DeclarationType, row.Identifier) {
		return assignedDeclaration{}, ErrDeclarationNotFound
	}
	return assignedDeclaration{
		GetMDMDeclarativeManifestRow: mdmdb.GetMDMDeclarativeManifestRow{
			DeclarationClass: row.DeclarationClass, DeclarationType: row.DeclarationType, Identifier: row.Identifier,
			ServerToken: row.ServerToken, Payload: row.Payload,
		},
		dispatch: declarationDispatch{assignmentID: row.AssignmentID, revisionID: row.RevisionID},
	}, err
}

func hasIdentifier(rows []mdmdb.GetMDMDeclarativeManifestRow, identifier string) bool {
	return slices.ContainsFunc(rows, func(row mdmdb.GetMDMDeclarativeManifestRow) bool { return row.Identifier == identifier })
}

// storedManifestLists reports whether the last evaluated manifest lists exactly
// this revision.
func storedManifestLists(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, row mdmdb.GetMDMDeclarativeManifestRow) (bool, error) {
	stored, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, enrolmentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var manifest Manifest
	if err := json.Unmarshal(stored.Manifest, &manifest); err != nil {
		return false, err
	}
	return manifest.lists(row), nil
}

// lists reports whether the manifest carries exactly this revision.
func (manifest Manifest) lists(row mdmdb.GetMDMDeclarativeManifestRow) bool {
	classes := map[string][]Item{
		"activation": manifest.Declarations.Activations, "asset": manifest.Declarations.Assets,
		"configuration": manifest.Declarations.Configurations, "management": manifest.Declarations.Management,
	}
	return slices.Contains(classes[row.DeclarationClass], Item{Identifier: row.Identifier, ServerToken: row.ServerToken})
}

func releaseGatedTypedStatus(operatingSystem string) bool {
	switch operatingSystem {
	case "tvOS", "watchOS", "visionOS":
		return true
	default:
		return false
	}
}

func (engine *PostgresEngine) status(ctx context.Context, input statusIngestion) error {
	request, projection, report := input.request, input.projection, input.canonical
	enrolmentID := request.EnrolmentID
	request.SignerCertificateDER = append([]byte(nil), request.SignerCertificateDER...)
	certificate, err := x509.ParseCertificate(request.SignerCertificateDER)
	if err != nil {
		return errors.New("declarative status signer witness is invalid")
	}
	digest := sha256.Sum256(request.SignerCertificateDER)
	signer := mdmdb.GetMDMDeclarationStatusSignerParams{EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), NormalisedID: request.Channel.NormalisedID, DeviceChannelID: request.Channel.DeviceChannelID, UserChannelID: pgtype.Text{String: request.Channel.UserChannelID, Valid: request.Channel.UserChannelID != ""}, EnrolmentType: request.Channel.Type, CertificateSha256: digest[:], CertificateDer: request.SignerCertificateDER, RequireIssuedIdentity: request.RequireIssuedIdentity}
	if engine == nil || engine.pool == nil {
		return errors.New("declarative store is unavailable")
	}
	// Keep default READ COMMITTED: replay recovery and classification must observe
	// a report and applied cursor that committed while this transaction waited on
	// the per-enrolment lock. A deadlock/serialization retry reruns the WHOLE
	// classification and observer transaction; it cannot publish a partial one.
	var attemptErr error
	for attempt := 0; attempt < 3; attempt++ {
		var betaDiagnosticGeneration pgtype.UUID
		attemptErr = storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			queries := mdmdb.New(engine.pool).WithTx(tx)
			if _, err := tx.Exec(ctx, targetLockTimeout); err != nil {
				return err
			}
			// A full report can remove a model even without an explicit model item.
			scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{
				EnrolmentIDs: []uuid.UUID{enrolmentID}, CertificateSHA256: [][]byte{digest[:]},
				RequireIssuedIdentity: request.RequireIssuedIdentity, WritesPlatform: request.Channel.UserChannelID == "",
			})
			if err != nil {
				return err
			}
			checkSigner := func() error {
				now := time.Now()
				if now.Before(certificate.NotBefore) || !now.Before(certificate.NotAfter) {
					return errors.New("declarative status signer has expired")
				}
				_, err := queries.GetMDMDeclarationStatusSigner(ctx, signer)
				return err
			}
			if err := checkSigner(); err != nil {
				return err
			}
			generation, err := mdmboundary.ReadAuthenticationGeneration(ctx, tx, request.Channel.DeviceChannelID)
			if err != nil {
				return err
			}
			// Capture provenance before this report replaces the retained fact. The
			// first current capability report must recompute even when its
			// document is byte-for-byte equal to the previous generation's.
			var capabilitiesCurrent bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_declaration_status_facts capability WHERE capability.enrolment_id=$1 AND capability.path='management.client-capabilities' AND `+statusfacts.CurrentGenerationFactPredicate("capability")+`)`, enrolmentID).Scan(&capabilitiesCurrent); err != nil {
				return err
			}
			modelState, stateErr := queries.GetMDMDeclarationStatusModelTargetState(ctx, pgconv.ZeroToNullUUID(enrolmentID))
			if stateErr != nil && !errors.Is(stateErr, pgx.ErrNoRows) {
				return stateErr
			}
			modelErrors := append([]string{}, modelState.ModelTargetErrorPaths...)
			previousModelPaths := []string{}
			if projection.FullReport || !modelState.LastAppliedReportID.Valid {
				if err := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(fact.path),ARRAY[]::text[]) FROM mdm_declaration_status_facts fact JOIN mdm_declaration_status_reports report ON report.id=fact.report_id AND report.enrolment_id=fact.enrolment_id WHERE fact.enrolment_id=$1 AND report.authentication_generation = $2::uuid AND `+statusfacts.CurrentGenerationFactPredicate("fact")+` AND fact.path IN ('device.model.family','device.model.identifier','device.operating-system.family','device.operating-system.version')`, pgconv.ZeroToNullUUID(enrolmentID), generation).Scan(&previousModelPaths); err != nil {
					return err
				}
			}
			if !modelState.LastAppliedReportID.Valid {
				modelErrors = uniqueSorted(append(modelErrors, previousModelPaths...))
			}
			firstReport, err := queries.InsertMDMDeclarationStatusFirstReport(ctx, mdmdb.InsertMDMDeclarationStatusFirstReportParams{ID: pgconv.ZeroToNullUUID(uuid.New()), EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), Report: append([]byte(nil), report...), AuthenticationGeneration: generation})
			conflicted := errors.Is(err, pgx.ErrNoRows)
			if conflicted {
				id, lookupErr := queries.GetMDMDeclarationStatusReportIDByDigest(ctx, mdmdb.GetMDMDeclarationStatusReportIDByDigestParams{EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), Report: append([]byte(nil), report...), AuthenticationGeneration: generation})
				if lookupErr != nil {
					return lookupErr
				}
				previous, readErr := queries.GetMDMDeclarationStatusReportProvenance(ctx, mdmdb.GetMDMDeclarationStatusReportProvenanceParams{ID: id, EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID)})
				if readErr != nil {
					return readErr
				}
				firstReport, err = mdmdb.InsertMDMDeclarationStatusFirstReportRow(previous), nil
			}
			if err != nil {
				return err
			}
			// Retention empties a report nothing reads. The same report arriving
			// again gets its body back here and its first receipt below, before
			// anything can name it as a source.
			restored := false
			if conflicted {
				if err := tx.QueryRow(ctx, `SELECT restore_mdm_declaration_status_report($1,$2::jsonb)`, uuid.UUID(firstReport.ID.Bytes), append([]byte(nil), report...)).Scan(&restored); err != nil {
					return err
				}
			}
			reportID := firstReport.ID
			replay := false
			if conflicted {
				replay = modelState.LastAppliedReportID.Valid && reportID.Valid && modelState.LastAppliedReportID.Bytes == reportID.Bytes
			}
			observedAt, err := queries.GetMDMDeclarationStatusObservedAt(ctx)
			if err != nil {
				return err
			}
			if !observedAt.Valid {
				return errors.New("declarative status observation time is missing")
			}
			observedAtTime := observedAt.Time
			manifestRecomputeFailed, capabilitiesObserved := false, false
			// Typed items outside the target's permitted set join the report's
			// dropped tally; their names and values are not logged.
			typedDropped := 0
			if replay {
				// The raw report is content-deduplicated, but this authenticated
				// arrival can still confirm certificates explicitly present in it.
				if err := inventory.RefreshDeclarativeCertificateExpiryReceipts(ctx, tx, enrolmentID, uuid.UUID(reportID.Bytes), observedAtTime, projection.Items); err != nil {
					return err
				}
			} else {
				priorRelease := false
				if projection.touchesReleaseTarget() {
					target, err := validationtarget.Read(ctx, queries, enrolmentID)
					if err != nil {
						return err
					}
					priorRelease = schema.Apple27_3OrLater(target)
				}
				modelErrors = resolveModelTargetErrors(modelErrors, projection)
				if err := applyStatusProjection(ctx, queries, pgconv.ZeroToNullUUID(enrolmentID), reportID, observedAt, projection); err != nil {
					return err
				}
				// Certificate inventory keeps the parsed DER the typed projection
				// drops, whether or not status subscriptions are on.
				if err := inventory.RecordDeclarativeReport(ctx, tx, enrolmentID, uuid.UUID(reportID.Bytes), observedAtTime, projection.Items, projection.FullReport); err != nil {
					return err
				}
				var typedTarget schema.Target
				readTypedTarget := func() (schema.Target, error) {
					row, err := queries.GetMDMDeclarationManifestTarget(ctx, pgconv.ZeroToNullUUID(enrolmentID))
					if errors.Is(err, pgx.ErrNoRows) {
						return schema.Target{}, nil
					}
					return manifestTargetOf(row), err
				}
				if engine.statusSubscriptionsEnabled {
					typedTarget, err = readTypedTarget()
					if err != nil {
						return err
					}
				}
				if err := recordDDMModelTarget(ctx, tx, queries, pgconv.ZeroToNullUUID(enrolmentID), generation, reportID, !conflicted, observedAt, projection, previousModelPaths, modelErrors); err != nil {
					return err
				}
				if engine.statusSubscriptionsEnabled {
					// These families' typed status is release-gated. Use the target
					// accepted by this report, not the release it just superseded.
					// An unresolved device may also have established its first target.
					if typedTarget.Channel == "device" && (typedTarget.OS == "" || releaseGatedTypedStatus(typedTarget.OS)) {
						after, err := readTypedTarget()
						if err != nil {
							return err
						}
						if after.OS == "" || releaseGatedTypedStatus(after.OS) {
							typedTarget = after
						}
					}
					previous, err := statusfacts.ReadEnrolment(ctx, tx, enrolmentID)
					if err != nil {
						return err
					}
					// The typed projection holds only what the enrolment's platform
					// subscribes to. A target whose platform cannot be resolved (no
					// row, or no operating system recorded yet) is unknown, not
					// unsubscribed: nothing from this report is stored typed, and the
					// projection already held is kept rather than erased.
					var allowed []string
					target := typedTarget
					resolved := target.OS != ""
					if resolved {
						allowed = StatusItemsForTarget(target)
						// Mail inventory is scoped to the Mac user channel and the
						// eligible iOS system or Shared iPad user channel. A platform
						// registry match alone does not make a report an account fact.
						allowed = slices.DeleteFunc(allowed, func(name string) bool {
							return isMailAccountStatus(name) && schema.Validate(schema.FamilyStatusItem, name, target) != nil
						})
						// Withhold typed package evidence from a known ineligible Mac,
						// not a supervised system channel whose full report omitted
						// the OS version. An absent version still cannot admit delivery.
						if target.OS == "macOS" && (target.Enrollment != "supervised" || target.Scope != "system" ||
							target.OSVersion != "" && schema.Validate(schema.FamilyStatusItem, "package.list", target) != nil) {
							allowed = slices.DeleteFunc(allowed, func(name string) bool { return name == "package.list" })
						}
						if releaseGatedTypedStatus(target.OS) {
							// These registries span releases and enrolment modes. Keep
							// unsupported reports as raw evidence, not typed inventory.
							// In particular, User Enrollment cannot supply device IDs.
							allowed = slices.DeleteFunc(allowed, func(name string) bool {
								return schema.Validate(schema.FamilyStatusItem, name, target) != nil
							})
						}
					}
					typedDropped = len(statusfacts.Disallowed(projection.Items, allowed))
					var next statusfacts.DeviceFacts
					if resolved {
						next, err = statusfacts.Apply(previous, projection.Items, projection.FullReport, uuid.UUID(reportID.Bytes), observedAtTime, allowed)
					} else if previous.SchemaVersion != 0 {
						next, err = statusfacts.Upgrade(previous)
					} else {
						next = statusfacts.Unreported()
					}
					if err != nil {
						return err
					}
					encoded, err := json.Marshal(next)
					if err != nil {
						return err
					}
					if err := queries.UpsertMDMEnrolmentDeviceFacts(ctx, mdmdb.UpsertMDMEnrolmentDeviceFactsParams{EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), ProjectionVersion: statusfacts.CurrentSchemaVersion, DeviceFacts: encoded, LastAppliedReportID: reportID, UpdatedAt: observedAt, AuthenticationGeneration: generation}); err != nil {
						return err
					}
				}
				recompute := false
				if projection.touchesReleaseTarget() {
					target, err := validationtarget.Read(ctx, queries, enrolmentID)
					if err != nil {
						return err
					}
					recompute = schema.Apple27_3OrLater(target) != priorRelease
				}
				if err := applyBatteryStatus(ctx, queries, pgconv.ZeroToNullUUID(enrolmentID), reportID, observedAt, projection); err != nil {
					return err
				}
				if capabilities, ok := projection.CapabilityFact(); ok {
					capabilitiesObserved = true
					changed, err := queries.UpdateMDMEnrolmentDeclarativeCapabilities(ctx, mdmdb.UpdateMDMEnrolmentDeclarativeCapabilitiesParams{ID: pgconv.ZeroToNullUUID(enrolmentID), DdmClientCapabilities: capabilities, UpdatedAt: observedAt})
					if err != nil {
						return err
					}
					recompute = recompute || changed == 1 || !capabilitiesCurrent
				}
				if recompute {
					nested, err := tx.Begin(ctx)
					if err != nil {
						return err
					}
					// Status ingestion queues no command, so a recorded failure is
					// left for the sweep, which clears it and synchronises.
					// All-devices rows are left to the sweep, which owes the
					// device a sync when they change.
					if _, err := storeManifestWith(ctx, mdmdb.New(engine.pool).WithTx(nested), pgconv.ZeroToNullUUID(enrolmentID), false, engine.statusSubscriptionsEnabled); err != nil {
						if rollbackErr := nested.Rollback(ctx); rollbackErr != nil {
							return rollbackErr
						}
						manifestRecomputeFailed = true
					} else if err := nested.Commit(ctx); err != nil {
						return err
					}
				}
			}
			params := mdmdb.UpsertMDMDeclarationStatusIngestParams{EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), LastReportID: reportID, LastReportAt: observedAt, DroppedTally: int64(projection.DroppedTally + typedDropped), UnknownTally: int64(projection.UnknownTally), ModelTargetErrorPaths: modelErrors, AuthenticationGeneration: generation}
			if replay {
				params.ReplayTally = 1
				// What a repeat leaves out was counted when it was applied.
				params.DroppedTally = 0
				params.UnknownTally = 0
			} else {
				params.AppliedTally = 1
				params.LastAppliedReportID = reportID
			}
			if projection.FullReport && !replay {
				params.LastFullReportAt = pgtype.Timestamptz{Time: observedAt.Time, Valid: true}
			}
			if capabilitiesObserved {
				params.CapabilitiesObservedAt = pgtype.Timestamptz{Time: observedAt.Time, Valid: true}
			}
			if manifestRecomputeFailed {
				params.ManifestRecomputeFailedAt = pgtype.Timestamptz{Time: observedAt.Time, Valid: true}
			}
			if err := queries.UpsertMDMDeclarationStatusIngest(ctx, params); err != nil {
				return err
			}
			if manifestRecomputeFailed {
				if err := queries.RecordMDMDeclarationManifestEvaluationFailure(ctx, pgconv.ZeroToNullUUID(enrolmentID)); err != nil {
					return err
				}
			}
			classification := "new-content"
			if conflicted {
				classification = "historical-reapplication"
			}
			if replay {
				classification = "last-applied-replay"
			}
			receipt, err := newStatusReceipt(tx, scope, input, firstReport, classification)
			if err != nil {
				return err
			}
			if !conflicted || restored {
				if err := recordC2FirstReceiptTx(ctx, queries, input, firstReport, receipt, typedDropped); err != nil {
					return err
				}
			}
			if err := updateMigrationDeclarationEvidence(ctx, tx, scope, receipt, projection); err != nil {
				return err
			}
			if engine.c2StatusObserver != nil {
				if err := engine.c2StatusObserver(ctx, tx, scope, enrolmentID, receipt); err != nil {
					return err
				}
			}
			if !replay && engine.profileStatusObserver != nil {
				if err := engine.profileStatusObserver(ctx, tx, scope, enrolmentID, projection); err != nil {
					return err
				}
			}
			if !replay {
				betaDiagnosticGeneration = generation
			}
			return checkSigner()
		})
		if attemptErr == nil {
			// Use the accepted generation even if the device authenticates again
			// before this best-effort read. No diagnostic error can undo commit.
			mismatches, err := countBetaAppliedTokenMismatches(ctx, mdmdb.New(engine.pool), pgconv.ZeroToNullUUID(enrolmentID), betaDiagnosticGeneration, projection)
			if err != nil {
				obs.Logger(ctx).WarnContext(ctx, "beta declaration issuance diagnostic unavailable")
			} else if mismatches > 0 {
				obs.Logger(ctx).WarnContext(ctx, "beta declaration applied token differs from issued revision", "mismatch_count", mismatches)
			}
			return nil
		}
		var pgErr *pgconn.PgError
		if !errors.As(attemptErr, &pgErr) || (pgErr.Code != "40001" && pgErr.Code != "40P01") {
			return attemptErr
		}
	}
	return attemptErr
}

func applyStatusProjection(ctx context.Context, queries *mdmdb.Queries, enrolmentID, reportID pgtype.UUID, observedAt pgtype.Timestamptz, projection StatusProjection) error {
	if projection.FullReport {
		if err := queries.DeleteAllMDMDeclarationStatusFacts(ctx, enrolmentID); err != nil {
			return err
		}
	} else {
		paths := append([]string(nil), projection.DeletedPaths...)
		for _, fact := range projection.Facts {
			paths = append(paths, fact.Path)
		}
		if len(paths) > 0 {
			if err := queries.DeleteMDMDeclarationStatusFacts(ctx, mdmdb.DeleteMDMDeclarationStatusFactsParams{EnrolmentID: enrolmentID, Paths: uniqueSorted(paths)}); err != nil {
				return err
			}
		}
	}
	var target schema.Target
	targetRead := false
	for _, fact := range projection.Facts {
		if fact.Path == schema.BatteryShipModeStatus {
			continue // applied after accepting this report's OS target evidence
		}
		item := statusItemForPath(fact.Path)
		if item == enhancedLoggingEligibilityPath || item == BetaEnrollmentStatus || isMailAccountStatus(item) {
			// A device can report an item it was never asked for. Apply the
			// same Apple support rules before exposing the fact; use the
			// locked enrolment target, not claims in this report.
			if !targetRead {
				row, err := queries.GetMDMDeclarationManifestTarget(ctx, enrolmentID)
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
				if err == nil {
					target = manifestTargetOf(row)
				}
				targetRead = true
			}
			if schema.Validate(schema.FamilyStatusItem, item, target) != nil {
				continue
			}
		}
		if err := queries.InsertMDMDeclarationStatusFact(ctx, mdmdb.InsertMDMDeclarationStatusFactParams{EnrolmentID: enrolmentID, StatusItem: item, Path: fact.Path, Value: fact.Value, ReportID: reportID, ObservedAt: observedAt}); err != nil {
			return err
		}
	}
	return nil
}

func (engine *PostgresEngine) enabled(ctx context.Context, enrolmentID uuid.UUID, channel mdmboundary.EnrolmentChannel) error {
	if engine == nil || engine.pool == nil || enrolmentID == uuid.Nil || channel.NormalisedID == "" || channel.DeviceChannelID == "" || channel.Type == "" {
		return errors.New("declarative request channel is invalid")
	}
	expectedChannel, err := expectedDeclarativeTargetChannel(channel)
	if err != nil {
		return err
	}
	return storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		queries := mdmdb.New(engine.pool).WithTx(tx)
		if _, err := queries.GetMDMEnrolmentDeclarativeState(ctx, pgconv.ZeroToNullUUID(enrolmentID)); err != nil {
			return fmt.Errorf("declarative management is not enabled: %w", err)
		}
		target, err := queries.GetMDMDeclarationValidationTarget(ctx, pgconv.ZeroToNullUUID(enrolmentID))
		if err != nil {
			return fmt.Errorf("load declarative request channel: %w", err)
		}
		if target.Channel != expectedChannel {
			return errors.New("declarative request channel does not match enrolment")
		}
		if target.NormalisedID != channel.NormalisedID ||
			target.DeviceChannelID != channel.DeviceChannelID ||
			target.EnrolmentType != channel.Type ||
			target.UserChannelID.Valid != (channel.UserChannelID != "") ||
			(target.UserChannelID.Valid && target.UserChannelID.String != channel.UserChannelID) {
			return errors.New("declarative request identity does not match enrolment")
		}
		return nil
	})
}

func expectedDeclarativeTargetChannel(channel mdmboundary.EnrolmentChannel) (string, error) {
	switch channel.Type {
	case "device", "user-enrollment-device":
		if channel.UserChannelID != "" {
			return "", errors.New("declarative device-class channel has a user channel ID")
		}
		return "device", nil
	case "user", "shared-ipad", "user-enrollment":
		if channel.UserChannelID == "" {
			return "", errors.New("declarative user-class channel is missing a user channel ID")
		}
		return "user", nil
	default:
		return "", errors.New("declarative request channel type is invalid")
	}
}

// Asset reads only non-credential bytes. Hosted credentials can only be opened
// by the certificate-authorised DataURL listener.
func (engine *PostgresEngine) Asset(ctx context.Context, enrolmentID uuid.UUID, identifier string) (Asset, error) {
	if engine == nil || engine.pool == nil || enrolmentID == uuid.Nil || identifier == "" {
		return Asset{}, errors.New("declarative asset request is invalid")
	}
	var asset Asset
	err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		queries := mdmdb.New(engine.pool).WithTx(tx)
		declaration, err := queries.GetMDMDeclarationPayload(ctx, mdmdb.GetMDMDeclarationPayloadParams{EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), Identifier: identifier})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeclarationNotFound
		}
		if err != nil {
			return err
		}
		if declaration.DeclarationClass != "asset" || assetstorage.IsCredential(declaration.DeclarationType) || strings.HasPrefix(identifier, ManagedAppPrefix) {
			return ErrDeclarationNotFound
		}
		var revised struct {
			contentType string
			content     []byte
			length      int64
			digest      []byte
		}
		revisedErr := tx.QueryRow(ctx, `SELECT asset.content_type, asset.content, asset.content_length, asset.content_sha256
FROM mdm_declaration_assignments AS assignment
JOIN mdm_declarations AS declaration ON declaration.id = assignment.declaration_id
JOIN mdm_declaration_asset_revisions AS asset ON asset.revision_id = declaration.current_revision_id
    AND asset.declaration_id = declaration.id
WHERE assignment.enrolment_id = $1 AND declaration.identifier = $2 AND asset.content_key_version IS NULL`,
			enrolmentID, identifier).Scan(&revised.contentType, &revised.content, &revised.length, &revised.digest)
		if revisedErr == nil {
			asset, err = buildAsset(revised.contentType, revised.content, revised.length, revised.digest)
			return err
		}
		if !errors.Is(revisedErr, pgx.ErrNoRows) {
			return revisedErr
		}
		row, err := queries.GetMDMDeclarationAsset(ctx, mdmdb.GetMDMDeclarationAssetParams{EnrolmentID: pgconv.ZeroToNullUUID(enrolmentID), Identifier: identifier})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeclarationNotFound
		}
		if err != nil {
			return err
		}
		asset, err = buildAsset(row.ContentType, row.Content, row.ContentLength, row.ContentSha256)
		return err
	})
	return asset, err
}

func isMailAccountStatus(item string) bool {
	return item == "account.list.mail.incoming" || item == "account.list.mail.outgoing"
}

func statusItemForPath(path string) string {
	for index, runeValue := range path {
		if runeValue == '[' {
			return path[:index]
		}
	}
	return path
}
