package command

import (
	"context"
	"errors"
	"slices"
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

// RequireTapAuthority requires software.manage for a tap that is not set up
// already. It reports whether that right was required. The caller has
// already checked operations.create.
func RequireTapAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, name, remote string, endpoints []uuid.UUID) (bool, error) {
	setUp, err := tapApproved(ctx, tx, name, remote, endpoints, nil)
	if err != nil || setUp {
		return false, err
	}
	return true, requireSoftwareAuthority(ctx, tx, agent, owner, session, now)
}

// namesTap reports whether Homebrew would add a tap that the target names.
func namesTap(operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1) bool {
	return operation == protocol.HomebrewPolicyOperationV1Install && strings.Count(target.Identity, "/") == 2
}

// configuredTapRemote is the fleet address chosen when a source was added
// or moved. An Operator reusing that source (or a device-specific policy)
// cannot publish a new fleet address. Older writers left the decision null.
// A request whose targets all closed cannot establish a source.
func configuredTapRemote(ctx context.Context, tx pgx.Tx, identity string, exclude uuid.UUID) (string, error) {
	var remote string
	err := tx.QueryRow(ctx, `SELECT o.git_remote_url FROM tap_operations o
 WHERE lower(o.tap_name)=ANY($1::text[]) AND o.id<>$2 AND o.requires_software_manage IS NOT FALSE
 AND EXISTS (SELECT FROM tap_operation_targets t WHERE t.operation_id=o.id AND t.state IN ('queued','offered','succeeded'))
 ORDER BY o.created_at DESC,o.id DESC LIMIT 1`, tapNames(identity), exclude).Scan(&remote)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return remote, err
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
	configured, err := configuredTapRemote(ctx, tx, identity, uuid.Nil)
	if err != nil {
		return false, err
	}
	remote, known := taptrust.DefaultRemote(identity)
	// GitHub serves one repository with and without the suffix.
	if known && (configured == remote || configured == remote+".git") {
		return false, nil
	}
	missing, err := missingTap(ctx, tx, identity, configured, endpoints, uuid.Nil, true)
	if err != nil || len(missing) == 0 {
		return false, err
	}
	if !known {
		return true, nil
	}
	trusted, err := policyTrustsTap(ctx, tx, identity, missing, remote, remote+".git")
	return !trusted, err
}

// TapSetUp reconstructs a legacy delivery decision. Exclude the request
// itself and count only successful deliveries as evidence of receipt.
func TapSetUp(ctx context.Context, tx pgx.Tx, name, remote string, endpoints []uuid.UUID, exclude uuid.UUID) (bool, error) {
	return tapApproved(ctx, tx, name, remote, endpoints, &exclude)
}

// A new request can distribute an approved fleet address to additional Macs.
// A legacy retry needs its own evidence for each Mac.
func tapApproved(ctx context.Context, tx pgx.Tx, name, remote string, endpoints []uuid.UUID, retry *uuid.UUID) (bool, error) {
	identity, ok := taptrust.CanonicalIdentity(name)
	if !ok || len(endpoints) == 0 {
		return false, nil
	}
	if official, ok := taptrust.DefaultRemote(identity); ok && remote == official && (identity == "homebrew/core" || identity == "homebrew/cask") {
		return true, nil
	}
	var exclude uuid.UUID
	if retry != nil {
		exclude = *retry
	}
	configured, err := configuredTapRemote(ctx, tx, identity, exclude)
	if err != nil {
		return false, err
	}
	if configured == remote {
		if retry == nil {
			return true, nil
		}
		endpoints, err = missingTap(ctx, tx, identity, remote, endpoints, exclude, false)
		if err != nil || len(endpoints) == 0 {
			return err == nil, err
		}
	}
	return policyTrustsTap(ctx, tx, identity, endpoints, remote)
}

// A successful target proves receipt on that Mac only while its latest
// successful address matches the fleet address. Inventory also shows a
// tap is present for an install, but cannot approve a particular remote.
func missingTap(ctx context.Context, tx pgx.Tx, identity, remote string, endpoints []uuid.UUID, exclude uuid.UUID, inventory bool) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT e.id FROM unnest($1::uuid[]) e(id)
WHERE (SELECT o.git_remote_url FROM tap_operation_targets t JOIN tap_operations o ON o.id=t.operation_id
    WHERE t.endpoint_id=e.id AND t.state='succeeded' AND lower(o.tap_name)=ANY($2::text[]) AND o.id<>$3
    ORDER BY t.terminal_at DESC,o.id DESC LIMIT 1) IS DISTINCT FROM $4
AND NOT ($5::boolean AND EXISTS (SELECT FROM device_homebrew_inventory_current_packages p
    WHERE p.device_id=e.id AND lower(p.tap_key)=ANY($2::text[])))`, endpoints, tapNames(identity), exclude, remote, inventory)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

func policyTrustsTap(ctx context.Context, tx pgx.Tx, identity string, endpoints []uuid.UUID, remotes ...string) (bool, error) {
	selected, err := policyservice.SelectedTapRemotes(ctx, tx, endpoints)
	if errors.Is(err, policyservice.ErrPolicyNotFound) || errors.Is(err, policyservice.ErrPolicyUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, endpoint := range endpoints {
		if !slices.Contains(remotes, selected[endpoint][identity]) {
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
