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

// requireSoftwareAuthority establishes the actor's authority to add a source of
// software. An agent credential keeps the operations.create grant of its route,
// and its issuing Owner must hold software.manage too. Errors are returned as
// RequireOperationWriteAuthority returns them.
func requireSoftwareAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time) error {
	if agent != nil {
		if agent.UserID != owner.String() {
			return auth.ErrSessionUnavailable
		}
		return auth.RequireAgentGrant(ctx, tx, *agent, authz.OperationsCreate, true, authz.SoftwareManage)
	}
	return auth.RequireRoutineSessionCapability(ctx, tx, owner, session, now, authz.SoftwareManage)
}

// RequireInstallAuthority requires software.manage for an install that would add
// a new tap. Homebrew adds and trusts the tap of a package named in full, as
// owner/tap/package, when the Mac does not have it. An upgrade or an uninstall
// adds no tap. The caller has already checked operations.create.
func RequireInstallAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, endpoints []uuid.UUID) error {
	if !namesTap(operation, target) {
		return nil
	}
	refused := requireSoftwareAuthority(ctx, tx, agent, owner, session, now)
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

// RequireTapAuthority reports whether the request approves a new fleet
// address. An Admin can move the fleet back to an address that a policy
// already provides. Using just that policy grants no right to move the fleet.
func RequireTapAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, name, remote string, endpoints []uuid.UUID) (bool, error) {
	identity, ok := taptrust.CanonicalIdentity(name)
	if !ok || len(endpoints) == 0 {
		return true, requireSoftwareAuthority(ctx, tx, agent, owner, session, now)
	}
	setUp, err := fleetTap(ctx, tx, identity, remote, uuid.Nil)
	if err != nil || setUp {
		return false, err
	}
	refused := requireSoftwareAuthority(ctx, tx, agent, owner, session, now)
	if !errors.Is(refused, auth.ErrSessionUnavailable) {
		return true, refused
	}
	if allowed, err := policyTrustsTap(ctx, tx, identity, endpoints, remote); err != nil || allowed {
		return false, err
	}
	return true, refused
}

// namesTap reports whether Homebrew would add a tap that the target names.
func namesTap(operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1) bool {
	return operation == protocol.HomebrewPolicyOperationV1Install && strings.Count(target.Identity, "/") == 2
}

// tapAddress returns the latest fleet approval. Older writers left the
// decision null. A failed delivery leaves the approval in force, but a
// request whose targets all closed establishes nothing. If there is only
// policy reuse, the address can confirm a receipt on a Mac, never a fleet grant.
func tapAddress(ctx context.Context, tx pgx.Tx, identity string, exclude uuid.UUID) (string, bool, error) {
	var remote string
	var approved bool
	err := tx.QueryRow(ctx, `SELECT o.git_remote_url, o.requires_software_manage IS NOT FALSE AS approved
 FROM tap_operations o
 WHERE lower(o.tap_name)=ANY($1::text[]) AND o.id<>$2
 AND EXISTS (SELECT FROM tap_operation_targets t WHERE t.operation_id=o.id AND t.closed_reason IS NULL)
 ORDER BY approved DESC,o.created_at DESC,o.id DESC LIMIT 1`, tapNames(identity), exclude).Scan(&remote, &approved)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	return remote, approved, err
}

// InstallAddsTap checks what Homebrew would clone on a Mac without
// the tap. A package install never establishes a fleet address.
func InstallAddsTap(ctx context.Context, tx pgx.Tx, operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, endpoints []uuid.UUID) (bool, error) {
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
	configured, approved, err := tapAddress(ctx, tx, identity, uuid.Nil)
	if err != nil {
		return false, err
	}
	remote, known := taptrust.DefaultRemote(identity)
	// GitHub serves one repository with and without the suffix.
	if approved && known && (configured == remote || configured == remote+".git") {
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
		if trusted, err := policyTrustsTap(ctx, tx, identity, missing, candidate); err != nil || trusted {
			return false, err
		}
	}
	return true, nil
}

// TapSetUp reconstructs the earlier writer's decision. A pending approval
// counts for the fleet, but this request cannot approve its own address.
func TapSetUp(ctx context.Context, tx pgx.Tx, name, remote string, endpoints []uuid.UUID, exclude uuid.UUID) (bool, error) {
	identity, ok := taptrust.CanonicalIdentity(name)
	if !ok || len(endpoints) == 0 {
		return false, nil
	}
	if setUp, err := fleetTap(ctx, tx, identity, remote, exclude); err != nil || setUp {
		return setUp, err
	}
	return policyTrustsTap(ctx, tx, identity, endpoints, remote)
}

func fleetTap(ctx context.Context, tx pgx.Tx, identity, remote string, exclude uuid.UUID) (bool, error) {
	if official, ok := taptrust.DefaultRemote(identity); ok && remote == official && (identity == "homebrew/core" || identity == "homebrew/cask") {
		return true, nil
	}
	configured, approved, err := tapAddress(ctx, tx, identity, exclude)
	return approved && configured == remote, err
}

func policyTrustsTap(ctx context.Context, tx pgx.Tx, identity string, endpoints []uuid.UUID, remote string) (bool, error) {
	selected, err := policyservice.SelectedTapRemotes(ctx, tx, endpoints)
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
