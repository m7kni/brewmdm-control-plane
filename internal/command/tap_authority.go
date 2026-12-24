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

// RequireTapAuthority requires software.manage for a tap that is not set up
// already. It reports whether that right was required. The caller has
// already checked operations.create.
func RequireTapAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, name, remote string, endpoints []uuid.UUID) (bool, error) {
	setUp, err := TapSetUp(ctx, tx, name, remote, endpoints, uuid.Nil)
	if err != nil || setUp {
		return false, err
	}
	return true, requireSoftwareAuthority(ctx, tx, agent, owner, session, now)
}

// namesTap reports whether Homebrew would add a tap that the target names.
func namesTap(operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1) bool {
	return operation == protocol.HomebrewPolicyOperationV1Install && strings.Count(target.Identity, "/") == 2
}

// InstallAddsTap reports whether an operation would put a tap on any endpoint
// that is neither there already nor set up. Homebrew clones its default remote
// for the name, so a tap set up with any other remote does not count.
//
// No Mac reports its taps. An installed package shows that its tap is there, and
// so does an operation that added the tap, until the tap is given another remote.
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
	rows, err := tx.Query(ctx, `SELECT endpoint.id FROM unnest($1::uuid[]) AS endpoint(id)
WHERE NOT EXISTS(SELECT 1 FROM device_homebrew_inventory_current_packages package
  WHERE package.device_id=endpoint.id AND lower(package.tap_key)=ANY($2::text[]))
AND NOT EXISTS(SELECT 1 FROM tap_operation_targets target JOIN tap_operations operation ON operation.id=target.operation_id
  WHERE target.endpoint_id=endpoint.id AND target.state='succeeded' AND lower(operation.tap_name)=ANY($2::text[])
)`, endpoints, tapNames(identity))
	if err != nil {
		return false, err
	}
	missing, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(missing) == 0 {
		return false, err
	}
	remote, ok := taptrust.DefaultRemote(identity)
	if !ok {
		return true, nil
	}
	// GitHub serves one repository with and without the suffix.
	for _, candidate := range []string{remote, remote + ".git"} {
		if setUp, err := TapSetUp(ctx, tx, identity, candidate, missing, uuid.Nil); err != nil || setUp {
			return false, err
		}
	}
	return true, nil
}

// TapSetUp reports whether a tap is already set up with exactly this remote for
// every endpoint. A tap is its name and its remote together, so a known name
// with another remote is a new tap. One is set up when it is a tap Homebrew
// itself provides, when the latest successful install on the endpoint used this remote,
// or when the policy selected for each endpoint trusts it with this remote.
// Exclude the operation being checked so it cannot authorise itself.
func TapSetUp(ctx context.Context, tx pgx.Tx, name, remote string, endpoints []uuid.UUID, exclude uuid.UUID) (bool, error) {
	identity, ok := taptrust.CanonicalIdentity(name)
	if !ok || len(endpoints) == 0 {
		return false, nil
	}
	if official, ok := taptrust.DefaultRemote(identity); ok && remote == official && (identity == "homebrew/core" || identity == "homebrew/cask") {
		return true, nil
	}
	rows, err := tx.Query(ctx, `SELECT e.id FROM unnest($1::uuid[]) e(id)
WHERE (SELECT o.git_remote_url FROM tap_operation_targets t JOIN tap_operations o ON o.id=t.operation_id
    WHERE t.endpoint_id=e.id AND t.state='succeeded' AND lower(o.tap_name)=ANY($2::text[]) AND o.id<>$3
    ORDER BY t.terminal_at DESC,o.id DESC LIMIT 1) IS DISTINCT FROM $4`, endpoints, tapNames(identity), exclude, remote)
	if err != nil {
		return false, err
	}
	missing, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(missing) == 0 {
		return err == nil, err
	}
	selected, err := policyservice.SelectedTapRemotes(ctx, tx, missing)
	if errors.Is(err, policyservice.ErrPolicyNotFound) || errors.Is(err, policyservice.ErrPolicyUnavailable) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, endpoint := range missing {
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
