package command

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/taptrust"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// requireTapSoftwareAuthority establishes fleet-wide software.manage authority
// for a direct tap creation or change without requiring operations.create.
func requireTapSoftwareAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time) error {
	if agent != nil {
		if agent.UserID != owner.String() {
			return auth.ErrSessionUnavailable
		}
		return auth.RequireAgentGrant(ctx, tx, *agent, authz.SoftwareManage, true)
	}
	return auth.RequireFleetSessionCapability(ctx, tx, owner, session, now, authz.SoftwareManage, false)
}

// requireInstallSoftwareAuthority establishes fleet-wide software.manage
// authority for an install operation that would add a tap. An agent credential
// keeps the operations.create grant of its route, and its issuing Owner must
// hold software.manage too.
func requireInstallSoftwareAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time) error {
	if agent != nil {
		if agent.UserID != owner.String() {
			return auth.ErrSessionUnavailable
		}
		return auth.RequireAgentGrant(ctx, tx, *agent, authz.OperationsCreate, true, authz.SoftwareManage)
	}
	return auth.RequireFleetSessionCapability(ctx, tx, owner, session, now, authz.SoftwareManage, false)
}

// RequireTapRouteAuthority admits a direct tap operation before idempotency
// lookup when the caller holds fleet-wide software.manage (without requiring
// operations.create) or operations.create for an already-configured tap.
func RequireTapRouteAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time) error {
	err := requireTapSoftwareAuthority(ctx, tx, agent, owner, session, now)
	if err == nil || !errors.Is(err, auth.ErrSessionUnavailable) {
		return err
	}
	if agent != nil {
		return err
	}
	return RequireOperationWriteAuthority(ctx, tx, nil, owner, session, now, authz.OperationsCreate)
}

// RequireInstallAuthority requires fleet-wide software.manage for an install
// that would add a new tap. Homebrew adds and trusts the tap of a package named
// in full, as owner/tap/package, when the Mac does not have it. An upgrade or
// an uninstall adds no tap. The caller has already checked operations.create.
func RequireInstallAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, endpoints []uuid.UUID) error {
	if !namesTap(operation, target) {
		return nil
	}
	refused := requireInstallSoftwareAuthority(ctx, tx, agent, owner, session, now)
	if !errors.Is(refused, auth.ErrSessionUnavailable) {
		return refused
	}
	if adds, err := InstallAddsTap(ctx, tx, operation, target, endpoints); err != nil {
		return err
	} else if adds {
		return refused
	}
	return nil
}

// RequireTapAuthority reports whether the request needed fleet-wide
// software.manage. New or changed taps require software.manage alone without
// operations.create; already-configured taps also admit operations.create.
func RequireTapAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, name, remote string, endpoints []uuid.UUID) (bool, error) {
	setUp, err := TapSetUp(ctx, tx, name, remote, endpoints, uuid.Nil)
	if err != nil || setUp {
		return false, err
	}
	return true, requireTapSoftwareAuthority(ctx, tx, agent, owner, session, now)
}

// namesTap reports whether Homebrew would add a tap that the target names.
func namesTap(operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1) bool {
	return operation == protocol.HomebrewPolicyOperationV1Install && strings.Count(target.Identity, "/") == 2
}

// The latest tap request sets the address, regardless of who could add
// it or whether delivery succeeded. Only a request whose targets all
// closed for requester access drops out. A legacy retry excludes itself.
func tapAddress(ctx context.Context, tx pgx.Tx, identity string, exclude uuid.UUID) (string, error) {
	var remote string
	err := tx.QueryRow(ctx, `SELECT o.git_remote_url FROM tap_operations o
 WHERE lower(o.tap_name)=ANY($1::text[]) AND o.id<>$2
 AND EXISTS (SELECT FROM tap_operation_targets t WHERE t.operation_id=o.id AND t.closed_reason IS NULL)
 ORDER BY o.created_at DESC,o.id DESC LIMIT 1`, tapNames(identity), exclude).Scan(&remote)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return remote, err
}

// InstallAddsTap checks what Homebrew would clone on a Mac without
// the tap. A package install never establishes a fleet address.
func InstallAddsTap(ctx context.Context, tx pgx.Tx, operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, endpoints []uuid.UUID) (bool, error) {
	return installAddsTap(ctx, tx, operation, target, endpoints, false)
}

// InstallAddsTapShared is InstallAddsTap in shared policy_state mode, for
// delivery-time callers (such as NextOffer) that already hold policy_state FOR
// SHARE and must not upgrade to FOR UPDATE in the same transaction (#126).
func InstallAddsTapShared(ctx context.Context, tx pgx.Tx, operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, endpoints []uuid.UUID) (bool, error) {
	return installAddsTap(ctx, tx, operation, target, endpoints, true)
}

func installAddsTap(ctx context.Context, tx pgx.Tx, operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, endpoints []uuid.UUID, shared bool) (bool, error) {
	if !namesTap(operation, target) {
		return false, nil
	}
	parts := strings.Split(target.Identity, "/")
	identity, ok := taptrust.CanonicalIdentity(parts[0] + "/" + parts[1])
	if !ok {
		return true, nil
	}
	if identity == "homebrew/core" || identity == "homebrew/cask" {
		return false, nil
	}
	configured, err := tapAddress(ctx, tx, identity, uuid.Nil)
	if err != nil {
		return false, err
	}
	remote, known := taptrust.DefaultRemote(identity)
	// GitHub serves one repository with and without the suffix.
	if known && (configured == remote || configured == remote+".git") {
		return false, nil
	}
	// A previous install or a successful add on this Mac establishes receipt.
	// Where only policy supplies a tap, its delivered address counts locally.
	rows, err := tx.Query(ctx, `SELECT e.id FROM unnest($1::uuid[]) e(id)
WHERE NOT EXISTS (SELECT FROM device_homebrew_inventory_current_packages p
    WHERE p.device_id=e.id AND lower(p.tap_key)=ANY($2::text[]))
AND NOT EXISTS (SELECT FROM tap_operation_targets t JOIN tap_operations o ON o.id=t.operation_id
    WHERE t.endpoint_id=e.id AND t.state='succeeded' AND lower(o.tap_name)=ANY($2::text[])
    AND o.git_remote_url=$3)`, endpoints, tapNames(identity), configured)
	if err != nil {
		return false, err
	}
	missing, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(missing) == 0 {
		return false, err
	}
	if !known {
		return true, nil
	}
	for _, candidate := range []string{remote, remote + ".git"} {
		if trusted, err := policyTrustsTap(ctx, tx, identity, missing, candidate, shared); err != nil || trusted {
			return false, err
		}
	}
	return true, nil
}

// TapSetUp checks a new request or reconstructs a previous writer's
// decision at delivery. A pending request cannot approve its own address.
func TapSetUp(ctx context.Context, tx pgx.Tx, name, remote string, endpoints []uuid.UUID, exclude uuid.UUID) (bool, error) {
	return tapSetUp(ctx, tx, name, remote, endpoints, exclude, false)
}

// TapSetUpShared is TapSetUp in shared policy_state mode, for delivery-time
// callers that hold policy_state FOR SHARE and must not upgrade to FOR UPDATE
// in the same transaction (#126).
func TapSetUpShared(ctx context.Context, tx pgx.Tx, name, remote string, endpoints []uuid.UUID, exclude uuid.UUID) (bool, error) {
	return tapSetUp(ctx, tx, name, remote, endpoints, exclude, true)
}

func tapSetUp(ctx context.Context, tx pgx.Tx, name, remote string, endpoints []uuid.UUID, exclude uuid.UUID, shared bool) (bool, error) {
	identity, ok := taptrust.CanonicalIdentity(name)
	if !ok || len(endpoints) == 0 {
		return false, nil
	}
	if official, ok := taptrust.DefaultRemote(identity); ok && remote == official && (identity == "homebrew/core" || identity == "homebrew/cask") {
		return true, nil
	}
	configured, err := tapAddress(ctx, tx, identity, exclude)
	if err != nil || configured == remote {
		return err == nil, err
	}
	return policyTrustsTap(ctx, tx, identity, endpoints, remote, shared)
}

func policyTrustsTap(ctx context.Context, tx pgx.Tx, identity string, endpoints []uuid.UUID, remote string, shared bool) (bool, error) {
	var selected map[uuid.UUID]map[string]string
	var err error
	if shared {
		selected, err = policyservice.SelectedTapRemotesShared(ctx, tx, endpoints)
	} else {
		selected, err = policyservice.SelectedTapRemotes(ctx, tx, endpoints)
	}
	if errors.Is(err, policyservice.ErrPolicyNotFound) || errors.Is(err, policyservice.ErrPolicyUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, endpoint := range endpoints {
		if selected[endpoint][identity] != remote {
			return false, nil
		}
	}
	return true, nil
}

// tapNames are the names Homebrew reads as one canonical tap.
func tapNames(identity string) []string {
	user, repository, _ := strings.Cut(identity, "/")
	return []string{identity, user + "/homebrew-" + repository, user + "/linuxbrew-" + repository}
}
