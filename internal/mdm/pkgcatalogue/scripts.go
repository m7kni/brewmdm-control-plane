package pkgcatalogue

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Scripts around a package (#2944). An item names one library script to run
// before its package is sent, one to run after it is installed and one that
// removes it. The item records the exact script revision that a person approved,
// and only that revision runs.
var (
	// ErrScriptsAttached means another delivery route cannot run the item's scripts.
	ErrScriptsAttached = fmt.Errorf("%w: scripts are attached to this catalogue item", ErrConflict)
	// ErrScriptApproval means a script that must run has a newer revision or is
	// archived, so nobody approved what would run.
	ErrScriptApproval = fmt.Errorf("%w: a script of this catalogue item needs approval", ErrConflict)
	// ErrScriptAgent means the Mac cannot run the item's scripts now.
	ErrScriptAgent = fmt.Errorf("%w: the Mac cannot run scripts", ErrConflict)
	// ErrScriptChanged means the named revision is no longer the script's latest.
	ErrScriptChanged = fmt.Errorf("%w: the script has a newer revision", ErrConflict)
	// ErrScriptUnavailable means the script is archived, unknown or cannot run.
	ErrScriptUnavailable = fmt.Errorf("%w: the script cannot be attached", ErrConflict)
)

// Approval states of an attached script.
const (
	ScriptApproved = "approved" // the approved revision is the script's latest
	ScriptChanged  = "changed"  // a newer revision exists: nothing runs until someone approves it
	ScriptArchived = "archived" // the script was archived: nothing runs
)

// ScriptChoice names the exact script revision that the caller approves.
type ScriptChoice struct {
	ScriptID uuid.UUID
	Revision int64
}

// ItemScriptChoices are the item's scripts after a change; nil means none.
type ItemScriptChoices struct{ PreInstall, PostInstall, Uninstall *ScriptChoice }

// ItemScript is one attached script and whether its approval still stands.
type ItemScript struct {
	ScriptID         string `json:"scriptId"`
	Name             string `json:"name"`
	ApprovedRevision int64  `json:"approvedRevision"`
	LatestRevision   int64  `json:"latestRevision"`
	State            string `json:"state"`
}

// ItemScripts are the scripts attached to one item.
type ItemScripts struct {
	PreInstall  *ItemScript `json:"preInstall"`
	PostInstall *ItemScript `json:"postInstall"`
	Uninstall   *ItemScript `json:"uninstall"`
}

// readItemScripts returns nil when no script is attached.
func readItemScripts(ctx context.Context, tx pgx.Tx, item uuid.UUID) (*ItemScripts, error) {
	rows, err := tx.Query(ctx, `SELECT x.stage, s.id, s.name, x.revision, s.latest_revision, s.archived_at IS NOT NULL
 FROM mdm_package_catalogue_items i
 CROSS JOIN LATERAL (VALUES ('pre-install', i.preinstall_script_id, i.preinstall_script_revision),
  ('post-install', i.postinstall_script_id, i.postinstall_script_revision),
  ('uninstall', i.uninstall_script_id, i.uninstall_script_revision)) x(stage, script_id, revision)
 JOIN managed_scripts s ON s.id = x.script_id
 WHERE i.id = $1`, item)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out *ItemScripts
	for rows.Next() {
		var stage string
		var id uuid.UUID
		var archived bool
		script := &ItemScript{State: ScriptApproved}
		if err := rows.Scan(&stage, &id, &script.Name, &script.ApprovedRevision, &script.LatestRevision, &archived); err != nil {
			return nil, err
		}
		script.ScriptID = id.String()
		if archived {
			script.State = ScriptArchived
		} else if script.LatestRevision != script.ApprovedRevision {
			script.State = ScriptChanged
		}
		if out == nil {
			out = &ItemScripts{}
		}
		switch stage {
		case StagePreInstall:
			out.PreInstall = script
		case StagePostInstall:
			out.PostInstall = script
		case StageUninstall:
			out.Uninstall = script
		}
	}
	return out, rows.Err()
}

// scriptsAttached reports whether the item runs any script. The caller holds the
// item lock.
func scriptsAttached(ctx context.Context, tx pgx.Tx, item uuid.UUID) (bool, error) {
	var attached bool
	err := tx.QueryRow(ctx, `SELECT num_nonnulls(preinstall_script_id, postinstall_script_id, uninstall_script_id) > 0
 FROM mdm_package_catalogue_items WHERE id = $1`, item).Scan(&attached)
	return attached, err
}

func scriptChoice(id pgtype.UUID, revision pgtype.Int8) *ScriptChoice {
	if !id.Valid {
		return nil
	}
	return &ScriptChoice{ScriptID: id.Bytes, Revision: revision.Int64}
}

func sameScript(a, b *ScriptChoice) bool {
	return (a == nil) == (b == nil) && (a == nil || *a == *b)
}

// SetItemScripts replaces the item's scripts; nil detaches one. Naming a script
// approves that exact revision, so the caller needs the right to approve packages
// and the right to manage scripts. A repeat of the current choice writes nothing.
// It queues nothing and does not change a script that a Mac was already sent.
func (s *Service) SetItemScripts(ctx context.Context, session auth.Session, itemID uuid.UUID, choices ItemScriptChoices) (ItemScripts, error) {
	who, err := browserActor(session)
	if err != nil {
		return ItemScripts{}, err
	}
	if itemID == uuid.Nil {
		return ItemScripts{}, ErrInvalid
	}
	wanted := [3]*ScriptChoice{choices.PreInstall, choices.PostInstall, choices.Uninstall}
	for _, choice := range wanted {
		if choice != nil && (choice.ScriptID == uuid.Nil || choice.Revision < 1) {
			return ItemScripts{}, ErrInvalid
		}
	}
	var out ItemScripts
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := who.requireCapability(ctx, tx, authz.SoftwareManage, authz.ScriptsManage)
		if err != nil {
			return err
		}
		// The item lock serialises this with route changes, offers and installs.
		target, err := loadLiveTarget(ctx, tx, itemID, true)
		if err != nil {
			return err
		}
		if target.route != RouteCommand {
			return ErrDeliveryRoute
		}
		var ids [3]pgtype.UUID
		var revisions [3]pgtype.Int8
		if err := tx.QueryRow(ctx, `SELECT preinstall_script_id, preinstall_script_revision, postinstall_script_id, postinstall_script_revision,
 uninstall_script_id, uninstall_script_revision FROM mdm_package_catalogue_items WHERE id = $1`, itemID).
			Scan(&ids[0], &revisions[0], &ids[1], &revisions[1], &ids[2], &revisions[2]); err != nil {
			return err
		}
		changed := false
		var changes [][2]*ScriptChoice
		var newIDs, newRevisions [3]any
		for i, choice := range wanted {
			current := scriptChoice(ids[i], revisions[i])
			changed = changed || !sameScript(current, choice)
			changes = append(changes, [2]*ScriptChoice{current, choice})
			if choice != nil {
				newIDs[i], newRevisions[i] = choice.ScriptID, choice.Revision
			}
		}
		if changed {
			// An approval that already stands is kept as it is, so that one stale
			// script does not stop a change to another.
			if err := approveScripts(ctx, tx, changes); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE mdm_package_catalogue_items SET preinstall_script_id = $2, preinstall_script_revision = $3,
 postinstall_script_id = $4, postinstall_script_revision = $5, uninstall_script_id = $6, uninstall_script_revision = $7 WHERE id = $1`,
				itemID, newIDs[0], newRevisions[0], newIDs[1], newRevisions[1], newIDs[2], newRevisions[2]); err != nil {
				return err
			}
			if err := auth.RecordAgentResource(ctx, tx, itemID.String()); err != nil {
				return err
			}
			fact := audit.MDMPackageCatalogue{Event: audit.MDMPackageCatalogueScriptsChanged, Actor: who.user, Session: who.session,
				AgentCredential: who.token, Item: itemID, At: now, PreInstallScript: auditScript(choices.PreInstall), PostInstallScript: auditScript(choices.PostInstall),
				UninstallScript: auditScript(choices.Uninstall)}
			if session.AgentGrant != nil {
				fact.AgentUse = session.AgentGrant.UseID
			}
			if err := s.append(ctx, tx, fact); err != nil {
				return err
			}
		}
		scripts, err := readItemScripts(ctx, tx, itemID)
		if err == nil && scripts != nil {
			out = *scripts
		}
		return err
	})
	if err != nil {
		return ItemScripts{}, err
	}
	return out, nil
}

// approveScripts checks each new choice in script order, so that two writers lock
// the scripts in the same order.
func approveScripts(ctx context.Context, tx pgx.Tx, changes [][2]*ScriptChoice) error {
	var chosen []ScriptChoice
	for _, change := range changes {
		if change[1] != nil && !sameScript(change[0], change[1]) {
			chosen = append(chosen, *change[1])
		}
	}
	slices.SortFunc(chosen, func(a, b ScriptChoice) int { return bytes.Compare(a.ScriptID[:], b.ScriptID[:]) })
	for _, choice := range chosen {
		switch err := managedscript.ApproveForCatalogue(ctx, tx, choice.ScriptID, choice.Revision); {
		case errors.Is(err, managedscript.ErrRevised):
			return ErrScriptChanged
		case errors.Is(err, managedscript.ErrNotFound), errors.Is(err, managedscript.ErrInvalid):
			return ErrScriptUnavailable
		case err != nil:
			return err
		}
	}
	return nil
}

func auditScript(choice *ScriptChoice) audit.CatalogueScript {
	if choice == nil {
		return audit.CatalogueScript{}
	}
	return audit.CatalogueScript{ID: choice.ScriptID, Revision: choice.Revision}
}
