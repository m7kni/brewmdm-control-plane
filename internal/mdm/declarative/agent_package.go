package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var ErrAgentPackageReserved = errors.New("agent package declaration reserved")

// ErrAgentPackageNotEnabled means the enrolment must enable declarative management before agent delivery.
var ErrAgentPackageNotEnabled = errors.New("declarative management is not enabled for agent package delivery")

const agentPackagePrefix = "app.brewmdm.agent-package."

var agentPackageInstallRequired = "Required"

// SaveAgentPackageTx is a narrow internal adapter for explicit agent delivery.
// The caller derives ManifestURL from immutable server-owned manifest material;
// no arbitrary payload, uninstall option or independent transaction enters
// here. It requests an automatic install (InstallBehavior.Install=Required). It
// never enables DDM and never reports observed installation success. A non-nil
// selector runs under the same scope, after eligibility and before any writes,
// and may identify one predecessor whose reserved pair is to be withdrawn.
func (engine *PostgresEngine) SaveAgentPackageTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment, delivery uuid.UUID, selectPredecessor func() (uuid.UUID, error), manifestURL string) (uuid.UUID, error) {
	if engine == nil || engine.pool == nil || tx == nil || enrolment == uuid.Nil || delivery == uuid.Nil || !strings.HasPrefix(manifestURL, "https://") {
		return uuid.Nil, ErrAgentPackageReserved
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return uuid.Nil, err
	}
	var enabled bool
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=enrolment.id), `+statusfacts.CurrentCapabilitiesExpression("enrolment")+`
 FROM mdm_enrolments enrolment WHERE enrolment.id=$1 AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL`, enrolment).Scan(&enabled, &raw)
	if err != nil {
		return uuid.Nil, err
	}
	if !enabled {
		return uuid.Nil, ErrAgentPackageNotEnabled
	}
	capabilities := ParseClientCapabilities(raw)
	if !capabilities.Permits("configuration", "com.apple.configuration.package") || !capabilities.Permits("activation", "com.apple.activation.simple") {
		return uuid.Nil, ErrAgentPackageReserved
	}
	if selectPredecessor != nil {
		predecessor, err := selectPredecessor()
		if err != nil {
			return uuid.Nil, err
		}
		if predecessor != uuid.Nil {
			if err := withdrawAgentPackagePair(ctx, tx, enrolment, predecessor); err != nil {
				return uuid.Nil, err
			}
		}
	}
	// An explicit agent delivery is an automatic install, so InstallBehavior.Install
	// is Required: Apple's schema defaults an omitted key to Optional, which would
	// only offer the package to the user. No uninstall field is supplied, so the
	// removal policy stays the device default (the package is not removed when the
	// declaration goes).
	payload, err := json.Marshal(schema.DeclarationComAppleConfigurationPackage{ManifestURL: manifestURL, InstallBehavior: &schema.DeclarationComAppleConfigurationPackageInstallBehavior{Install: &agentPackageInstallRequired}})
	if err != nil {
		return uuid.Nil, err
	}
	identifier := agentPackagePrefix + delivery.String()
	var affected []pgtype.UUID
	configuration, err := engine.saveTxWithOrigin(ctx, tx, SaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.package", Identifier: identifier, Payload: payload, EnrolmentIDs: []uuid.UUID{enrolment}, deferredManifests: &affected}, "agent_package", scope)
	if err != nil {
		return uuid.Nil, err
	}
	activation, err := json.Marshal(struct {
		StandardConfigurations []string `json:"StandardConfigurations"`
	}{[]string{identifier}})
	if err != nil {
		return uuid.Nil, err
	}
	if _, err := engine.saveTxWithOrigin(ctx, tx, SaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: identifier + ".activation", Payload: activation, EnrolmentIDs: []uuid.UUID{enrolment}, deferredManifests: &affected}, "agent_package", scope); err != nil {
		return uuid.Nil, err
	}
	for _, id := range affected {
		if err := engine.finishPackagePairManifest(ctx, mdmdb.New(tx), id, identifier, ErrAgentPackageReserved); err != nil {
			return uuid.Nil, err
		}
	}
	return configuration, nil
}

// withdrawAgentPackagePair removes only the delivery's direct assignments.
// The declarations, revisions and delivery receipt remain immutable history.
func withdrawAgentPackagePair(ctx context.Context, tx pgx.Tx, enrolment, predecessor uuid.UUID) error {
	identifier := agentPackagePrefix + predecessor.String()
	var configuration, activation uuid.UUID
	var assigned int
	err := tx.QueryRow(ctx, `SELECT config.id, activation.id,
 (SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=delivery.enrolment_id AND declaration_id IN (config.id,activation.id))
 FROM mdm_agent_package_deliveries delivery
 JOIN mdm_declarations config ON config.id=delivery.declaration_id AND config.identifier=$3
 JOIN mdm_declaration_revisions config_revision ON config_revision.id=config.current_revision_id AND config_revision.declaration_id=config.id
 JOIN mdm_declarations activation ON activation.identifier=$4
 JOIN mdm_declaration_revisions activation_revision ON activation_revision.id=activation.current_revision_id AND activation_revision.declaration_id=activation.id
 WHERE delivery.id=$1 AND delivery.enrolment_id=$2 AND delivery.route='declaration' AND delivery.superseded_at IS NULL
 AND config.origin='agent_package' AND config.declaration_class='configuration' AND config.declaration_type='com.apple.configuration.package'
 AND config_revision.payload->>'ManifestURL'=delivery.manifest_url
 AND activation.origin='agent_package' AND activation.declaration_class='activation' AND activation.declaration_type='com.apple.activation.simple'
 AND activation_revision.payload->'StandardConfigurations'=jsonb_build_array(config.identifier)`, predecessor, enrolment, identifier, identifier+".activation").Scan(&configuration, &activation, &assigned)
	if errors.Is(err, pgx.ErrNoRows) {
		return mdmboundary.ErrAgentPackagePredecessor
	}
	if err != nil {
		return err
	}
	if assigned == 0 {
		return nil
	}
	if assigned != 2 {
		return mdmboundary.ErrAgentPackagePredecessor
	}
	removed, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_assignments
 WHERE enrolment_id=$1 AND declaration_id IN ($2,$3) AND cohort_workload_id IS NULL`, enrolment, configuration, activation)
	if err != nil {
		return err
	}
	if removed.RowsAffected() != 2 {
		return mdmboundary.ErrAgentPackagePredecessor
	}
	return nil
}

func (engine *PostgresEngine) finishPackagePairManifest(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, identifier string, unavailable error) error {
	if err := storeManifest(ctx, queries, enrolmentID, engine.statusSubscriptionsEnabled); err != nil {
		return err
	}
	manifest, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, enrolmentID)
	if err != nil {
		return err
	}
	var listed Manifest
	if err := json.Unmarshal(manifest.Manifest, &listed); err != nil {
		return err
	}
	if !hasManifestItem(listed.Declarations.Configurations, identifier) || !hasManifestItem(listed.Declarations.Activations, identifier+".activation") {
		// Retry reconciliation after a current report instead of selecting a
		// revision that could not be offered or announcing a partial pair.
		return unavailable
	}
	if _, err := clearMissedEvaluation(ctx, queries, enrolmentID); err != nil {
		return err
	}
	return queueManifestSync(ctx, queries, enrolmentID, true)
}

func hasManifestItem(items []Item, identifier string) bool {
	for _, item := range items {
		if item.Identifier == identifier {
			return true
		}
	}
	return false
}
