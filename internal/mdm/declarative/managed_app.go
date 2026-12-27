package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// ManagedAppPrefix reserves the server's Apps and Books app configuration and
// activation identifiers. One pair is published per install, assigned to one
// enrolment. Library and credential references, the automatic update choice and the
// install mode change in place.
const ManagedAppPrefix = "app.brewmdm.managed-app."

const managedAppDeclarationType = "com.apple.configuration.app.managed"

// ErrManagedAppUnavailable means the pair cannot be served to this device now:
// its manifest would not list both declarations.
var ErrManagedAppUnavailable = errors.New("managed app declaration pair unavailable")

// PublishManagedAppTx stores one install's app.managed configuration and its
// activation together, assigned to the one enrolment, then recomputes that
// enrolment's manifest and queues a DDM sync. The caller plans the payload under
// the same scope (store identity, install and licence behaviour) and owns the
// transaction. It never enables DDM and never reports installation: the device's
// app.managed.list status is the only install evidence.
func (engine *PostgresEngine) PublishManagedAppTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, install uuid.UUID, payload []byte) (uuid.UUID, error) {
	if engine == nil || engine.pool == nil || tx == nil || enrolment == uuid.Nil || install == uuid.Nil {
		return uuid.Nil, ErrManagedAppUnavailable
	}
	// Only a store app is published here: the licence the caller holds is for an
	// App Store item, so a manifest or takeover source is never accepted.
	var body schema.DeclarationComAppleConfigurationAppManaged
	if json.Unmarshal(payload, &body) != nil || body.AppStoreID == nil || *body.AppStoreID == "" || body.BundleID != nil || body.ManifestURL != nil || body.AppComposedIdentifier != nil {
		return uuid.Nil, errDeclarationValidation
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return uuid.Nil, err
	}
	// The install producer holds the roster lease and the unit and install
	// locks. Resolve against this target before the first manifest is visible.
	payload, _, err := withAppReferences(ctx, tx, enrolment, install, payload)
	if err != nil {
		return uuid.Nil, err
	}
	if payload, _, err = withUpdateBehavior(ctx, tx, enrolment, install, payload); err != nil {
		return uuid.Nil, err
	}
	identifier := ManagedAppPrefix + install.String()
	activation, err := json.Marshal(map[string][]string{"StandardConfigurations": {identifier}})
	if err != nil {
		return uuid.Nil, err
	}
	var affected []pgtype.UUID
	var configuration uuid.UUID
	for _, request := range []SaveRequest{
		{DeclarationClass: "configuration", DeclarationType: managedAppDeclarationType, Identifier: identifier, Payload: payload},
		{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: identifier + ".activation", Payload: activation},
	} {
		request.EnrolmentIDs = []uuid.UUID{enrolment}
		request.managedApp = true
		request.deferredManifests = &affected
		id, err := engine.saveTx(ctx, tx, request, scope)
		if err != nil {
			return uuid.Nil, err
		}
		if request.DeclarationClass == "configuration" {
			configuration = id
		}
	}
	if err := engine.finishPackagePairManifest(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(enrolment), identifier, ErrManagedAppUnavailable); err != nil {
		return uuid.Nil, err
	}
	return configuration, nil
}

// ReviseManagedAppTx sets the install mode of a published declaration, Required or
// Optional, in place. The identifier and assignment stay, so nothing is withdrawn
// from the device, and the new ServerToken makes the device read the declaration
// again. The caller planned the install under the same scope and owns the
// transaction.
//
// A Mac app that already has the mode is sent again with the same meaning. Equal
// payloads are one revision with one token, so the payload states Apple's default
// for iOSApp, or leaves it out, whichever the current revision does not.
func (engine *PostgresEngine) ReviseManagedAppTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, install uuid.UUID, mode string) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	var declaration uuid.UUID
	var payload []byte
	err := tx.QueryRow(ctx, `SELECT d.id,CASE WHEN r.payload#>>'{InstallBehavior,Install}' IS DISTINCT FROM $3 THEN jsonb_set(r.payload,'{InstallBehavior,Install}',to_jsonb($3::text))
 WHEN r.payload ? 'iOSApp' THEN r.payload-'iOSApp' ELSE r.payload||'{"iOSApp":false}' END `+ownedManagedAppSource()+` AND i.id=$2`, enrolment, install, mode).Scan(&declaration, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrManagedAppUnavailable
	}
	if err != nil {
		return err
	}
	if payload, _, err = withAppReferences(ctx, tx, enrolment, install, payload); err != nil {
		return err
	}
	if payload, _, err = withUpdateBehavior(ctx, tx, enrolment, install, payload); err != nil {
		return err
	}
	identifier := ManagedAppPrefix + install.String()
	var affected []pgtype.UUID
	if _, err := engine.saveTx(ctx, tx, SaveRequest{DeclarationID: declaration, DeclarationClass: "configuration", DeclarationType: managedAppDeclarationType, Identifier: identifier,
		Payload: payload, managedApp: true, deferredManifests: &affected}, scope); err != nil {
		return err
	}
	return engine.finishPackagePairManifest(ctx, mdmdb.New(tx), pgconv.ZeroToNullUUID(enrolment), identifier, ErrManagedAppUnavailable)
}

// WithdrawManagedAppTx removes the install's pair from the enrolment and queues
// an ordinary DDM sync. Apple removes a declaratively managed app when its
// configuration goes; the licence is untouched.
func (engine *PostgresEngine) WithdrawManagedAppTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, install uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	identifier := ManagedAppPrefix + install.String()
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments a USING mdm_declarations d WHERE d.id=a.declaration_id AND a.enrolment_id=$1 AND starts_with(d.identifier,$2) AND d.declaration_type='com.apple.asset.data' AND a.cohort_workload_id IS NULL`, enrolment, identifier+".config."); err != nil {
		return err
	}
	return engine.withdrawServerPairTx(ctx, tx, scope, enrolment, identifier)
}

// withdrawServerPairTx removes a server-published configuration and its
// activation from one enrolment. The declarations and revisions stay as history.
func (engine *PostgresEngine) withdrawServerPairTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, identifier string) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments a USING mdm_declarations d
 WHERE a.declaration_id=d.id AND a.enrolment_id=$1 AND d.identifier IN ($2,$3) AND a.cohort_workload_id IS NULL`, enrolment, identifier, identifier+".activation"); err != nil {
		return err
	}
	// A checked-out target no longer receives manifests. Its stored direct
	// assignments must not keep a server publication alive, and its old device
	// evidence should not be rewritten just to withdraw them.
	var active bool
	if err := tx.QueryRow(ctx, `SELECT enabled AND NOT checked_out FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&active); err != nil || !active {
		return err
	}
	queries := mdmdb.New(tx)
	if err := storeManifest(ctx, queries, pgconv.ZeroToNullUUID(enrolment), engine.statusSubscriptionsEnabled); err != nil {
		return err
	}
	return queueManifestSync(ctx, queries, pgconv.ZeroToNullUUID(enrolment), true)
}

// serverOwnedPair names the per-device configurations and activations the
// server publishes. An operator never assigns or unassigns one.
func serverOwnedPair(identifier string) bool {
	return strings.HasPrefix(identifier, betaPrefix) || strings.HasPrefix(identifier, OptionalPackagePrefix) || strings.HasPrefix(identifier, ManagedAppPrefix)
}
