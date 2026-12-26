package access

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customrole"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

const (
	// LimitedAdministratorRoleName is the ready-made custom role offered in
	// release A to replace a local limited Admin while retaining group scope.
	LimitedAdministratorRoleName = "Limited administrator"
)

var (
	// ErrUpgradePlanStale reports a version mismatch against the locked current state.
	ErrUpgradePlanStale = fmt.Errorf("%w: upgrade plan version is stale", ErrConflict)
	// ErrUpgradePlanConflict reports a blocker, unequal mapping union, ineligible
	// group, role-name conflict, full catalogue or directory-controlled subject.
	ErrUpgradePlanConflict = fmt.Errorf("%w: upgrade plan conflicts with current access", ErrConflict)
)

// UpgradeScopeKind is either "fleet" or "groups".
type UpgradeScopeKind string

const (
	UpgradeScopeFleet  UpgradeScopeKind = "fleet"
	UpgradeScopeGroups UpgradeScopeKind = "groups"
)

// UpgradeScope is the wire scope contract: {"kind":"fleet"} or
// {"kind":"groups","deviceGroupIds":[...]}.
type UpgradeScope struct {
	Kind           UpgradeScopeKind `json:"kind"`
	DeviceGroupIDs []string         `json:"deviceGroupIds,omitzero"`
}

// UpgradeCapabilityLoss names one capability dropped relative to the frozen
// pre-upgrade Admin preset and whether it already required fleet-wide access.
type UpgradeCapabilityLoss struct {
	Capability       string `json:"capability"`
	AlreadyFleetWide bool   `json:"alreadyFleetWide"`
	Note             string `json:"note"`
}

// UpgradeLimitedAdminRole describes the ready-made Limited administrator custom
// role offered before confirmation.
type UpgradeLimitedAdminRole struct {
	Name              string                  `json:"name"`
	Capabilities      []string                `json:"capabilities"`
	ConflictingName   bool                    `json:"conflictingName"`
	ExistingRoleID    *string                 `json:"existingRoleId"`
	RoleCatalogueFull bool                    `json:"roleCatalogueFull"`
	LostCapabilities  []UpgradeCapabilityLoss `json:"lostCapabilities"`
}

// UpgradeRoleAlternative shows the named capability losses for choosing a
// narrower built-in or existing custom role instead of pre-upgrade Admin.
type UpgradeRoleAlternative struct {
	Role             string   `json:"role"`
	CustomRoleID     *string  `json:"customRoleId"`
	Name             string   `json:"name"`
	DirectoryAllowed bool     `json:"directoryAllowed"`
	Capabilities     []string `json:"capabilities"`
	LostCapabilities []string `json:"lostCapabilities"`
}

// UpgradeDeviceGroup describes a device group selectable for mapping scopes.
type UpgradeDeviceGroup struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Eligible bool   `json:"eligible"`
}

// UpgradePersonMappingMatch is one directory mapping matched by a person.
type UpgradePersonMappingMatch struct {
	ConnectionID    string  `json:"connectionId"`
	ExternalGroupID string  `json:"externalGroupId"`
	DisplayName     *string `json:"displayName"`
	Role            string  `json:"role"`
	Winning         bool    `json:"winning"`
}

// UpgradeLimitedPerson includes historical limits on permanently removed accounts.
type UpgradeLimitedPerson struct {
	UserID                    string                      `json:"userId"`
	DisplayName               *string                     `json:"displayName"`
	DirectoryUsername         *string                     `json:"directoryUsername"`
	State                     string                      `json:"state"`
	Removed                   bool                        `json:"removed"`
	Role                      string                      `json:"role"`
	CustomRoleID              *string                     `json:"customRoleId"`
	CustomRoleName            *string                     `json:"customRoleName"`
	RoleSource                *string                     `json:"roleSource"`
	DirectoryManaged          bool                        `json:"directoryManaged"`
	Scope                     UpgradeScope                `json:"scope"`
	EmptyLimit                bool                        `json:"emptyLimit"`
	CarryOverAutomatically    bool                        `json:"carryOverAutomatically"`
	NeedsAdminResolution      bool                        `json:"needsAdminResolution"`
	DirectoryAdminRestoreRisk bool                        `json:"directoryAdminRestoreRisk"`
	MissingWinner             bool                        `json:"missingWinner"`
	MatchingMappings          []UpgradePersonMappingMatch `json:"matchingMappings"`
	LostCapabilities          []string                    `json:"lostCapabilities"`
	ResolutionPaths           []string                    `json:"resolutionPaths"`
}

// UpgradeDormantLimit is a stored device-group scope row on an Owner or a
// roleless user that has no effect today and is discarded during conversion.
type UpgradeDormantLimit struct {
	UserID            string   `json:"userId"`
	DisplayName       *string  `json:"displayName"`
	DirectoryUsername *string  `json:"directoryUsername"`
	State             string   `json:"state"`
	Reason            string   `json:"reason"`
	DeviceGroupIDs    []string `json:"deviceGroupIds"`
	EmptyLimit        bool     `json:"emptyLimit"`
}

// UpgradeMissingWinner is a directory-sourced person whose stored role has no
// matching winning directory mapping.
type UpgradeMissingWinner struct {
	UserID            string  `json:"userId"`
	DisplayName       *string `json:"displayName"`
	DirectoryUsername *string `json:"directoryUsername"`
	State             string  `json:"state"`
	StoredRole        string  `json:"storedRole"`
	WinningRole       *string `json:"winningRole"`
	Limited           bool    `json:"limited"`
}

// UpgradeMappingMember is one person affected by a directory group mapping.
type UpgradeMappingMember struct {
	UserID            string   `json:"userId"`
	DisplayName       *string  `json:"displayName"`
	DirectoryUsername *string  `json:"directoryUsername"`
	State             string   `json:"state"`
	CurrentRole       *string  `json:"currentRole"`
	RoleSource        *string  `json:"roleSource"`
	Limited           bool     `json:"limited"`
	DeviceGroupIDs    []string `json:"deviceGroupIds"`
	EmptyLimit        bool     `json:"emptyLimit"`
	Winning           bool     `json:"winning"`
	ProtectedOwner    bool     `json:"protectedOwner"`
	Conflicting       bool     `json:"conflicting"`
}

// UpgradeMappingPlan describes one configured directory group mapping.
type UpgradeMappingPlan struct {
	ConnectionID    string                 `json:"connectionId"`
	ExternalGroupID string                 `json:"externalGroupId"`
	DisplayName     *string                `json:"displayName"`
	Role            string                 `json:"role"`
	NeedsDecision   bool                   `json:"needsDecision"`
	SavedScope      *UpgradeScope          `json:"savedScope"`
	ProposedScope   UpgradeScope           `json:"proposedScope"`
	MustSplit       bool                   `json:"mustSplit"`
	SplitReasons    []string               `json:"splitReasons"`
	AffectedMembers []UpgradeMappingMember `json:"affectedMembers"`
}

// UpgradePlanBlocker identifies one condition preventing a valid conversion.
type UpgradePlanBlocker struct {
	Code            string  `json:"code"`
	Message         string  `json:"message"`
	UserID          *string `json:"userId,omitempty"`
	ConnectionID    *string `json:"connectionId,omitempty"`
	ExternalGroupID *string `json:"externalGroupId,omitempty"`
	GroupID         *string `json:"groupId,omitempty"`
}

// UpgradePlanView is the full Owner-only upgrade readiness projection.
type UpgradePlanView struct {
	Version              string                   `json:"version"`
	PlanRequired         bool                     `json:"planRequired"`
	Confirmed            bool                     `json:"confirmed"`
	Drifted              bool                     `json:"drifted"`
	ReadyToConfirm       bool                     `json:"readyToConfirm"`
	ConfirmedAt          *time.Time               `json:"confirmedAt"`
	ConfirmedByUserID    *string                  `json:"confirmedByUserId"`
	LimitedAdministrator UpgradeLimitedAdminRole  `json:"limitedAdministrator"`
	RoleAlternatives     []UpgradeRoleAlternative `json:"roleAlternatives"`
	DeviceGroups         []UpgradeDeviceGroup     `json:"deviceGroups"`
	LimitedPeople        []UpgradeLimitedPerson   `json:"limitedPeople"`
	DormantLimits        []UpgradeDormantLimit    `json:"dormantLimits"`
	MissingWinners       []UpgradeMissingWinner   `json:"missingWinners"`
	Mappings             []UpgradeMappingPlan     `json:"mappings"`
	Blockers             []UpgradePlanBlocker     `json:"blockers"`
}

// ConfirmUpgradePlanMapping is one mapping scope choice submitted on PUT.
type ConfirmUpgradePlanMapping struct {
	ConnectionID    string       `json:"connectionId"`
	ExternalGroupID string       `json:"externalGroupId"`
	Scope           UpgradeScope `json:"scope"`
}

// ConfirmUpgradePlanRequest is the body of PUT /api/v1/access/upgrade-plan.
type ConfirmUpgradePlanRequest struct {
	ExpectedVersion string                      `json:"expectedVersion"`
	Confirmed       bool                        `json:"confirmed"`
	Mappings        []ConfirmUpgradePlanMapping `json:"mappings"`
}

// ReplaceLimitedAdminRequest is the body of POST /api/v1/access/upgrade-plan/replacements.
type ReplaceLimitedAdminRequest struct {
	ExpectedVersion string `json:"expectedVersion"`
	UserID          string `json:"userId"`
}

// PreUpgradeAdminCapabilities returns the frozen pre-parity Admin capability
// set (46 capabilities) used to compute exact named capability losses in
// release A, independently of later Admin parity changes.
func PreUpgradeAdminCapabilities() []authz.Capability {
	caps := []authz.Capability{
		authz.AccessMutate,
		authz.AccessRead,
		authz.AuditRead,
		authz.BrewConfigurationManage,
		authz.BrewConfigurationRead,
		authz.CatalogueRequestsManage,
		authz.CatalogueRequestsRead,
		authz.CommandsRead,
		authz.CommandsRun,
		authz.ConformanceRead,
		authz.CustomAttributesManage,
		authz.CustomAttributesRead,
		authz.DeviceGroupsManage,
		authz.DeviceGroupsRead,
		authz.DeviceSecretsReveal,
		authz.MDMCommandsCancel,
		authz.DeviceDestructive,
		authz.DiagnosticsManage,
		authz.EndpointUpdateManage,
		authz.EndpointUpdateRead,
		authz.FleetConfigApply,
		authz.FleetConfigExport,
		authz.FleetConfigPlan,
		authz.FleetMetadataManage,
		authz.FleetMetadataRead,
		authz.FleetMetadataRedact,
		authz.FleetRead,
		authz.FleetRingManage,
		authz.FleetRingRead,
		authz.GovernanceMutate,
		authz.GovernanceRead,
		authz.MDMEnrolmentLinksManage,
		authz.MDMLocationRead,
		authz.MDMLostModeManage,
		authz.MDMRemoteOperations,
		authz.OperationsCancel,
		authz.OperationsCreate,
		authz.OperationsRead,
		authz.PolicyRead,
		authz.ReportsManage,
		authz.ReportsRead,
		authz.ScriptsManage,
		authz.ScriptsRun,
		authz.SoftwareManage,
		authz.VettedCommandsRun,
		authz.VulnerabilitiesRead,
	}
	slices.Sort(caps)
	return caps
}

// LimitedAdministratorCapabilities returns the exact 37 eligible capabilities
// from the frozen pre-upgrade Admin set: intersecting with authz.Grantable()
// and excluding scripts.manage and software.manage, which both require
// fleet-wide access.
func LimitedAdministratorCapabilities() []authz.Capability {
	grantable := authz.Grantable()
	result := make([]authz.Capability, 0, 37)
	for _, cap := range PreUpgradeAdminCapabilities() {
		if !grantable.Has(cap) || cap == authz.ScriptsManage || cap == authz.SoftwareManage {
			continue
		}
		result = append(result, cap)
	}
	slices.Sort(result)
	return result
}

// LimitedAdministratorLosses returns the 9 capabilities dropped when replacing
// a pre-upgrade limited Admin with Limited administrator.
func LimitedAdministratorLosses() []UpgradeCapabilityLoss {
	kept := make(map[authz.Capability]bool, 37)
	for _, cap := range LimitedAdministratorCapabilities() {
		kept[cap] = true
	}
	losses := make([]UpgradeCapabilityLoss, 0, 9)
	for _, cap := range PreUpgradeAdminCapabilities() {
		if kept[cap] {
			continue
		}
		losses = append(losses, describeAdminCapabilityLoss(cap))
	}
	return losses
}

func describeAdminCapabilityLoss(cap authz.Capability) UpgradeCapabilityLoss {
	switch cap {
	case authz.AccessMutate:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: true, Note: "Access changes already required fleet-wide access."}
	case authz.FleetConfigApply:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: true, Note: "Fleet configuration apply already required fleet-wide access."}
	case authz.FleetConfigExport:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: true, Note: "Fleet configuration export already required fleet-wide access."}
	case authz.FleetConfigPlan:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: true, Note: "Fleet configuration planning already required fleet-wide access."}
	case authz.GovernanceMutate:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: true, Note: "Governance changes already required fleet-wide access."}
	case authz.MDMEnrolmentLinksManage:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: true, Note: "Enrolment link management already required fleet-wide access."}
	case authz.MDMRemoteOperations:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: false, Note: "Drops scoped remote MDM operations on assigned devices."}
	case authz.ScriptsManage:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: false, Note: "Drops script authoring, approval and management, which requires fleet-wide access."}
	case authz.SoftwareManage:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: false, Note: "Drops software catalogue, Homebrew tap and application management, which requires fleet-wide access."}
	default:
		return UpgradeCapabilityLoss{Capability: string(cap), AlreadyFleetWide: false, Note: "Dropped compared to pre-upgrade Admin."}
	}
}

func adminLossesAgainst(held []authz.Capability) []string {
	set := make(map[authz.Capability]bool, len(held))
	for _, cap := range held {
		set[cap] = true
	}
	losses := make([]string, 0)
	for _, cap := range PreUpgradeAdminCapabilities() {
		if !set[cap] {
			losses = append(losses, string(cap))
		}
	}
	return losses
}

// ReadUpgradePlan returns the Owner-only release A upgrade plan projection in
// a strictly read-only transaction. Non-Owners and read-only tokens receive
// ErrForbidden before any data is read.
func (service *Service) ReadUpgradePlan(ctx context.Context, session auth.Session) (UpgradePlanView, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return UpgradePlanView{}, ErrUnavailable
	}
	actorID, sessionID, agent, ok := validateUpgradePlanActor(ctx, session)
	if !ok {
		return UpgradePlanView{}, ErrForbidden
	}
	var view UpgradePlanView
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		if err := authorizeUpgradePlanOwner(ctx, tx, session, actorID, sessionID, agent, false); err != nil {
			return err
		}
		var readErr error
		view, _, readErr = readUpgradePlanTx(ctx, tx)
		return readErr
	})
	if err != nil {
		return UpgradePlanView{}, classifyUpgradePlanError(err)
	}
	return view, nil
}

// ConfirmUpgradePlan validates and saves the singleton conversion plan under
// lock, records access.plan.confirmed, and leaves all active roles, scopes and
// pending decisions unchanged.
func (service *Service) ConfirmUpgradePlan(ctx context.Context, session auth.Session, req ConfirmUpgradePlanRequest) (UpgradePlanView, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return UpgradePlanView{}, ErrUnavailable
	}
	parsedMappings, err := parseConfirmUpgradePlanRequest(req)
	if err != nil {
		return UpgradePlanView{}, err
	}
	actorID, sessionID, agent, ok := validateUpgradePlanActor(ctx, session)
	if !ok {
		return UpgradePlanView{}, ErrForbidden
	}
	var view UpgradePlanView
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if err := authorizeUpgradePlanOwner(ctx, tx, session, actorID, sessionID, agent, true); err != nil {
			return err
		}
		current, raw, err := readUpgradePlanTx(ctx, tx)
		if err != nil {
			return err
		}
		if req.ExpectedVersion != current.Version {
			return ErrUpgradePlanStale
		}
		if !current.ReadyToConfirm {
			return ErrUpgradePlanConflict
		}
		if err := validateSubmittedPlan(raw, parsedMappings); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `DELETE FROM public.access_plan`); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.access_plan (singleton, snapshot, confirmed_by, confirmed_at) VALUES (true, '{}'::jsonb, $1, $2)`, actorID, now); err != nil {
			return ErrUnavailable
		}
		keys := make([]scim.MappingKey, 0, len(parsedMappings))
		for key := range parsedMappings {
			keys = append(keys, key)
		}
		slices.SortFunc(keys, scim.CompareMappingKey)
		for _, key := range keys {
			scope := parsedMappings[key]
			if _, err := tx.Exec(ctx, `INSERT INTO public.access_plan_mappings (singleton, connection_id, external_group_id, limited) VALUES (true, $1, $2, $3)`, key.ConnectionID, key.ExternalGroupID, scope.Limited); err != nil {
				return ErrUnavailable
			}
			if scope.Limited && len(scope.GroupIDs) > 0 {
				if _, err := tx.Exec(ctx, `INSERT INTO public.access_plan_groups (connection_id, external_group_id, group_id) SELECT $1, $2, group_id FROM unnest($3::uuid[]) AS requested(group_id)`, key.ConnectionID, key.ExternalGroupID, scope.GroupIDs); err != nil {
					return ErrUnavailable
				}
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE public.access_plan SET snapshot = (SELECT snapshot FROM public.access_snapshot) WHERE singleton`); err != nil {
			return ErrUnavailable
		}
		entry, err := audit.NewAccessPlanConfirmed(actorID, now.UTC())
		if err != nil {
			return ErrInvalidInput
		}
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return fmt.Errorf("%w: append upgrade plan audit: %w", ErrUnavailable, err)
		}
		if agent {
			if err := auth.RecordAgentResource(ctx, tx, actorID.String()); err != nil {
				return fmt.Errorf("%w: link upgrade plan confirmation to credential use: %w", ErrUnavailable, err)
			}
		}
		view, _, err = readUpgradePlanTx(ctx, tx)
		return err
	})
	if err != nil {
		return UpgradePlanView{}, classifyUpgradePlanError(err)
	}
	return view, nil
}

// ReplaceLimitedAdmin creates or reuses the exact Limited administrator custom
// role and replaces one local limited Admin's role while preserving every
// assigned device group (including an empty group set).
func (service *Service) ReplaceLimitedAdmin(ctx context.Context, session auth.Session, req ReplaceLimitedAdminRequest) (UpgradePlanView, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return UpgradePlanView{}, ErrUnavailable
	}
	if !validSHA256Hex(req.ExpectedVersion) {
		return UpgradePlanView{}, ErrInvalidInput
	}
	subjectID, err := canonicalUUID(req.UserID)
	if err != nil {
		return UpgradePlanView{}, ErrInvalidInput
	}
	actorID, sessionID, agent, ok := validateUpgradePlanActor(ctx, session)
	if !ok {
		return UpgradePlanView{}, ErrForbidden
	}
	if actorID == subjectID {
		return UpgradePlanView{}, ErrForbidden
	}
	var view UpgradePlanView
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if err := apitoken.LockMintedTokensInTx(ctx, tx, subjectID); err != nil {
			return ErrUnavailable
		}
		if err := authorizeUpgradePlanOwner(ctx, tx, session, actorID, sessionID, agent, true); err != nil {
			return err
		}
		current, _, err := readUpgradePlanTx(ctx, tx)
		if err != nil {
			return err
		}
		if req.ExpectedVersion != current.Version {
			return ErrUpgradePlanStale
		}
		var currentRole authz.Role
		var state string
		var removed bool
		var roleSource *string
		if err := tx.QueryRow(ctx, `SELECT COALESCE(role,''), state, removed_at IS NOT NULL, role_source FROM users WHERE id=$1 FOR UPDATE`, subjectID).Scan(&currentRole, &state, &removed, &roleSource); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUpgradePlanConflict
			}
			return ErrUnavailable
		}
		if state != "active" || removed || currentRole != authz.Admin {
			return ErrUpgradePlanConflict
		}
		var scoped bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_device_group_scopes WHERE user_id=$1)`, subjectID).Scan(&scoped); err != nil {
			return ErrUnavailable
		}
		if !scoped {
			return ErrUpgradePlanConflict
		}
		// Never silently convert directory authority to local authority.
		var directoryManaged bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scim_identities WHERE user_id=$1)`, subjectID).Scan(&directoryManaged); err != nil {
			return ErrUnavailable
		}
		if directoryManaged || (roleSource != nil && *roleSource == "scim") {
			return ErrUpgradePlanConflict
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		ensured, err := customrole.EnsureInTx(ctx, tx, service.appender, session, actorID, now, customrole.Definition{
			Name:         LimitedAdministratorRoleName,
			Capabilities: capabilityStrings(LimitedAdministratorCapabilities()),
		})
		if err != nil {
			if errors.Is(err, customrole.ErrNameInUse) || errors.Is(err, customrole.ErrLimit) {
				return ErrUpgradePlanConflict
			}
			return ErrUnavailable
		}
		// Keep user_device_group_scopes and user_device_group_scope_groups
		// untouched so every assigned group (including an empty set) survives.
		if err := service.applyLocalCustomRoleTx(ctx, tx, actorID, subjectID, currentRole, ensured.Version.ID, agent, now); err != nil {
			if errors.Is(err, ErrConflict) {
				return ErrUpgradePlanConflict
			}
			return err
		}
		view, _, err = readUpgradePlanTx(ctx, tx)
		return err
	})
	if err != nil {
		return UpgradePlanView{}, classifyUpgradePlanError(err)
	}
	return view, nil
}

func clearStaleUpgradePlanIfNoLimitedPeople(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `DELETE FROM public.access_plan WHERE NOT EXISTS (SELECT 1 FROM public.access_before WHERE limited)`)
	return err
}

func validateUpgradePlanActor(ctx context.Context, session auth.Session) (uuid.UUID, uuid.UUID, bool, bool) {
	if session.ReadGrant != nil {
		return uuid.Nil, uuid.Nil, false, false
	}
	actorID, actorErr := canonicalUUID(session.UserID)
	if actorErr != nil {
		return uuid.Nil, uuid.Nil, false, false
	}
	if session.AgentGrant != nil {
		if session.ID != "" || session.Scope != "" {
			return uuid.Nil, uuid.Nil, false, false
		}
		return actorID, uuid.Nil, true, true
	}
	if _, delegated := auth.AdmittedAgent(ctx); delegated {
		return uuid.Nil, uuid.Nil, false, false
	}
	sessionID, sessionErr := canonicalUUID(session.ID)
	if session.Scope != authz.GeneralSession || sessionErr != nil {
		return uuid.Nil, uuid.Nil, false, false
	}
	return actorID, sessionID, false, true
}

func authorizeUpgradePlanOwner(ctx context.Context, tx pgx.Tx, session auth.Session, actorID, sessionID uuid.UUID, agent, mutation bool) error {
	if agent {
		if err := auth.RequireAgentOwnerGrant(ctx, tx, session, "", mutation); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		return nil
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	if mutation {
		err = auth.RequireFreshOIDCOwnerSession(ctx, tx, actorID, sessionID, now)
	} else {
		err = auth.RequireOIDCOwnerSessionRead(ctx, tx, actorID, sessionID, now)
	}
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return ErrUnavailable
	}
	return nil
}

type liveRoleRow struct {
	id   uuid.UUID
	name string
	caps []string
}

type upgradePlanRawState struct {
	groups     map[uuid.UUID]UpgradeDeviceGroup
	mappings   []scim.DirectoryGroupMatch
	mappingSet map[scim.MappingKey]scim.ProvisionedRole
	members    []scim.DirectoryMemberScopeInput
}

func readUpgradePlanTx(ctx context.Context, tx pgx.Tx) (UpgradePlanView, upgradePlanRawState, error) {
	// 1. Read the canonical access_snapshot and existing access_plan metadata.
	var currentSnapshotBytes []byte
	if err := tx.QueryRow(ctx, `SELECT snapshot::text FROM public.access_snapshot`).Scan(&currentSnapshotBytes); err != nil {
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	var planExists bool
	var planMatchesSnapshot bool
	var confirmedBy uuid.NullUUID
	var confirmedAt *time.Time
	planErr := tx.QueryRow(ctx, `SELECT p.confirmed_by, p.confirmed_at, (p.snapshot = s.snapshot)
		FROM public.access_plan p
		CROSS JOIN public.access_snapshot s
		WHERE p.singleton`).Scan(&confirmedBy, &confirmedAt, &planMatchesSnapshot)
	switch {
	case planErr == nil:
		planExists = true
	case errors.Is(planErr, pgx.ErrNoRows):
		planExists = false
	default:
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}

	// 2. Read device groups and their current protected_target_eligible flag.
	groupRows, err := tx.Query(ctx, `SELECT g.id, g.name, COALESCE(r.protected_target_eligible, false)
		FROM public.device_groups g
		LEFT JOIN public.device_group_revisions r ON r.group_id = g.id AND r.revision = g.current_revision
		ORDER BY g.name, g.id`)
	if err != nil {
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	deviceGroups := []UpgradeDeviceGroup{}
	groupByID := map[uuid.UUID]UpgradeDeviceGroup{}
	for groupRows.Next() {
		var id uuid.UUID
		var name string
		var eligible bool
		if err := groupRows.Scan(&id, &name, &eligible); err != nil {
			groupRows.Close()
			return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
		}
		g := UpgradeDeviceGroup{ID: id.String(), Name: name, Eligible: eligible}
		deviceGroups = append(deviceGroups, g)
		groupByID[id] = g
	}
	if groupRows.Err() != nil {
		groupRows.Close()
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	groupRows.Close()

	// 3. Read live custom roles to evaluate Limited administrator and alternatives.
	limitedAdminCaps := LimitedAdministratorCapabilities()
	limitedAdminCapStrings := capabilityStrings(limitedAdminCaps)
	roleRows, err := tx.Query(ctx, `SELECT r.id, r.name,
			ARRAY(SELECT c.capability FROM public.custom_role_capabilities c WHERE c.role_id = r.id ORDER BY c.capability),
			(r.name_fold = pg_catalog.casefold($1 COLLATE pg_catalog.pg_c_utf8))
		FROM public.custom_roles r
		WHERE r.retired_at IS NULL
		ORDER BY r.name, r.id`, LimitedAdministratorRoleName)
	if err != nil {
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	var liveRoleCount int64
	var existingLimitedAdminID *string
	var conflictingLimitedAdminName bool
	var liveRoles []liveRoleRow
	for roleRows.Next() {
		var row liveRoleRow
		var nameFoldMatches bool
		if err := roleRows.Scan(&row.id, &row.name, &row.caps, &nameFoldMatches); err != nil {
			roleRows.Close()
			return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
		}
		liveRoleCount++
		liveRoles = append(liveRoles, row)
		if nameFoldMatches {
			if row.name == LimitedAdministratorRoleName && slices.Equal(row.caps, limitedAdminCapStrings) {
				idStr := row.id.String()
				existingLimitedAdminID = &idStr
			} else {
				conflictingLimitedAdminName = true
			}
		}
	}
	if roleRows.Err() != nil {
		roleRows.Close()
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	roleRows.Close()
	roleCatalogueFull := existingLimitedAdminID == nil && !conflictingLimitedAdminName &&
		accesscontrol.ValidateBoundV1("liveCustomRolesMaximum", liveRoleCount+1) != nil

	// 4. Read all SCIM group role mappings and saved access_plan_mappings/groups.
	mappingRows, err := tx.Query(ctx, `SELECT m.connection_id, m.external_group_id, g.display_name, m.role
		FROM public.scim_group_role_mappings m
		LEFT JOIN public.scim_groups g ON g.connection_id = m.connection_id AND g.external_group_id = m.external_group_id
		ORDER BY m.connection_id, m.external_group_id`)
	if err != nil {
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	type mappingMeta struct {
		key         scim.MappingKey
		displayName *string
		role        scim.ProvisionedRole
	}
	var mappingMetas []mappingMeta
	mappingDisplayName := map[scim.MappingKey]*string{}
	mappingSet := map[scim.MappingKey]scim.ProvisionedRole{}
	scimMappings := []scim.DirectoryGroupMatch{}
	for mappingRows.Next() {
		var item mappingMeta
		var roleStr string
		if err := mappingRows.Scan(&item.key.ConnectionID, &item.key.ExternalGroupID, &item.displayName, &roleStr); err != nil {
			mappingRows.Close()
			return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
		}
		item.role = scim.ProvisionedRole(roleStr)
		mappingMetas = append(mappingMetas, item)
		mappingDisplayName[item.key] = item.displayName
		mappingSet[item.key] = item.role
		scimMappings = append(scimMappings, scim.DirectoryGroupMatch{Key: item.key, Role: item.role})
	}
	if mappingRows.Err() != nil {
		mappingRows.Close()
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	mappingRows.Close()

	savedPlanScopes := map[scim.MappingKey]scim.MappingScope{}
	if planExists {
		pmRows, err := tx.Query(ctx, `SELECT p.connection_id, p.external_group_id, p.limited,
				ARRAY(SELECT g.group_id FROM public.access_plan_groups g WHERE g.connection_id = p.connection_id AND g.external_group_id = p.external_group_id ORDER BY g.group_id)
			FROM public.access_plan_mappings p
			ORDER BY p.connection_id, p.external_group_id`)
		if err != nil {
			return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
		}
		for pmRows.Next() {
			var key scim.MappingKey
			var limited bool
			var groups []uuid.UUID
			if err := pmRows.Scan(&key.ConnectionID, &key.ExternalGroupID, &limited, &groups); err != nil {
				pmRows.Close()
				return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
			}
			savedPlanScopes[key] = scim.MappingScope{Limited: limited, GroupIDs: groups}.Normalise()
		}
		if pmRows.Err() != nil {
			pmRows.Close()
			return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
		}
		pmRows.Close()
	}

	// 5. Read all access_matches rows.
	matchRows, err := tx.Query(ctx, `SELECT user_id, connection_id, external_group_id, role, precedence
		FROM public.access_matches
		ORDER BY user_id, connection_id, external_group_id`)
	if err != nil {
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	type rawMatch struct {
		key        scim.MappingKey
		role       scim.ProvisionedRole
		precedence int64
	}
	matchesByUser := map[uuid.UUID][]rawMatch{}
	scimMatchesByUser := map[uuid.UUID][]scim.DirectoryGroupMatch{}
	usersByMapping := map[scim.MappingKey][]uuid.UUID{}
	for matchRows.Next() {
		var userID uuid.UUID
		var m rawMatch
		var roleStr string
		if err := matchRows.Scan(&userID, &m.key.ConnectionID, &m.key.ExternalGroupID, &roleStr, &m.precedence); err != nil {
			matchRows.Close()
			return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
		}
		m.role = scim.ProvisionedRole(roleStr)
		matchesByUser[userID] = append(matchesByUser[userID], m)
		scimMatchesByUser[userID] = append(scimMatchesByUser[userID], scim.DirectoryGroupMatch{Key: m.key, Role: m.role})
		usersByMapping[m.key] = append(usersByMapping[m.key], userID)
	}
	if matchRows.Err() != nil {
		matchRows.Close()
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	matchRows.Close()

	// 6. Read all relevant people in access_before (limited, SCIM-sourced, or matching any mapping).
	personRows, err := tx.Query(ctx, `SELECT b.user_id, b.role, b.custom_role_id, c.name, b.role_source, b.limited, b.groups,
			u.display_name, u.state, u.removed_at,
			(SELECT si.user_name FROM public.scim_identities si WHERE si.user_id = b.user_id ORDER BY si.active DESC, si.id LIMIT 1),
			EXISTS(SELECT 1 FROM public.scim_identities si WHERE si.user_id = b.user_id)
		FROM public.access_before b
		JOIN public.users u ON u.id = b.user_id
		LEFT JOIN public.custom_roles c ON c.id = b.custom_role_id
		WHERE b.limited OR b.role_source = 'scim'
		   OR EXISTS (SELECT 1 FROM public.access_matches m WHERE m.user_id = b.user_id)
		ORDER BY b.user_id`)
	if err != nil {
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	type personRecord struct {
		userID            uuid.UUID
		role              string
		customRoleID      uuid.NullUUID
		customRoleName    *string
		roleSource        *string
		limited           bool
		groups            []uuid.UUID
		displayName       *string
		state             string
		removed           bool
		directoryUsername *string
		directoryManaged  bool
	}
	var people []personRecord
	var removedPeople []string
	personByID := map[uuid.UUID]personRecord{}
	memberInputs := []scim.DirectoryMemberScopeInput{}
	for personRows.Next() {
		var p personRecord
		var removedAt *time.Time
		if err := personRows.Scan(
			&p.userID, &p.role, &p.customRoleID, &p.customRoleName, &p.roleSource, &p.limited, &p.groups,
			&p.displayName, &p.state, &removedAt, &p.directoryUsername, &p.directoryManaged,
		); err != nil {
			personRows.Close()
			return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
		}
		p.removed = removedAt != nil
		people = append(people, p)
		// Removal is terminal, unlike disablement. Keep the stored role and
		// limit in the review but never project an assignment from a former
		// member or require a directory winner for them.
		if removedAt != nil {
			removedPeople = append(removedPeople, p.userID.String())
			// access_snapshot retains roles but not lifecycle dates.
			if confirmedAt != nil && removedAt.After(*confirmedAt) {
				planMatchesSnapshot = false
			}
			continue
		}
		personByID[p.userID] = p
		roleCopy := p.role
		memberInputs = append(memberInputs, scim.DirectoryMemberScopeInput{
			UserID:      p.userID,
			CurrentRole: &roleCopy,
			RoleSource:  p.roleSource,
			Limited:     p.limited,
			GroupIDs:    p.groups,
			Matches:     scimMatchesByUser[p.userID],
		})
	}
	if personRows.Err() != nil {
		personRows.Close()
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	personRows.Close()

	// 7. Read dormant limits: stored scope rows on Owners or roleless users.
	dormantRows, err := tx.Query(ctx, `SELECT u.id, u.display_name,
			(SELECT si.user_name FROM public.scim_identities si WHERE si.user_id = u.id ORDER BY si.active DESC, si.id LIMIT 1),
			u.state, u.role IS NOT NULL,
			ARRAY(SELECT g.group_id FROM public.user_device_group_scope_groups g WHERE g.user_id = u.id ORDER BY g.group_id)
		FROM public.user_device_group_scopes sc
		JOIN public.users u ON u.id = sc.user_id
		WHERE u.role IS NULL OR u.role = $1
		ORDER BY u.id`, authz.Owner)
	if err != nil {
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	dormantLimits := []UpgradeDormantLimit{}
	for dormantRows.Next() {
		var uid uuid.UUID
		var displayName *string
		var dirUser *string
		var state string
		var hasRole bool
		var groups []uuid.UUID
		if err := dormantRows.Scan(&uid, &displayName, &dirUser, &state, &hasRole, &groups); err != nil {
			dormantRows.Close()
			return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
		}
		reason := "roleless"
		if hasRole {
			reason = "owner-role"
		}
		groupStrings := uuidStrings(groups)
		dormantLimits = append(dormantLimits, UpgradeDormantLimit{
			UserID:            uid.String(),
			DisplayName:       displayName,
			DirectoryUsername: dirUser,
			State:             state,
			Reason:            reason,
			DeviceGroupIDs:    groupStrings,
			EmptyLimit:        len(groupStrings) == 0,
		})
	}
	if dormantRows.Err() != nil {
		dormantRows.Close()
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}
	dormantRows.Close()

	// 8. Evaluate directory precedence, equal-role unions and split conflicts.
	eval := scim.EvaluateDirectoryScopes(scimMappings, memberInputs, nil)
	var savedEval *scim.DirectoryScopeEvaluation
	if planExists {
		evaluated := scim.EvaluateDirectoryScopes(scimMappings, memberInputs, savedPlanScopes)
		savedEval = &evaluated
	}

	// 9. Assemble limited people, missing winners, mappings and blockers.
	limitedAdminLosses := LimitedAdministratorLosses()
	limitedAdminLossNames := make([]string, 0, len(limitedAdminLosses))
	for _, loss := range limitedAdminLosses {
		limitedAdminLossNames = append(limitedAdminLossNames, loss.Capability)
	}
	limitedPeople := []UpgradeLimitedPerson{}
	missingWinners := []UpgradeMissingWinner{}
	blockers := []UpgradePlanBlocker{}
	planRequired := false

	for _, p := range people {
		uidStr := p.userID.String()
		memberEval := eval.Members[p.userID]
		if memberEval.MissingWinner {
			var winRole *string
			if memberEval.WinningRole != "" {
				w := string(memberEval.WinningRole)
				winRole = &w
			}
			missingWinners = append(missingWinners, UpgradeMissingWinner{
				UserID:            uidStr,
				DisplayName:       p.displayName,
				DirectoryUsername: p.directoryUsername,
				State:             p.state,
				StoredRole:        p.role,
				WinningRole:       winRole,
				Limited:           p.limited,
			})
			blockers = append(blockers, UpgradePlanBlocker{
				Code:    "missing-directory-winner",
				Message: "Directory-managed person has a stored role with no matching winning group mapping. Synchronise the directory before confirming.",
				UserID:  &uidStr,
			})
		}
		if !p.limited {
			continue
		}
		planRequired = true
		matches := make([]UpgradePersonMappingMatch, 0, len(matchesByUser[p.userID]))
		dirAdminRisk := false
		for _, m := range matchesByUser[p.userID] {
			if scim.RoleRank(m.role) == 1 {
				dirAdminRisk = true
			}
			matches = append(matches, UpgradePersonMappingMatch{
				ConnectionID:    m.key.ConnectionID.String(),
				ExternalGroupID: m.key.ExternalGroupID,
				DisplayName:     mappingDisplayName[m.key],
				Role:            string(m.role),
				Winning:         m.precedence == 1,
			})
		}
		isAdmin := !p.removed && p.role == string(authz.Admin)
		isSCIM := p.roleSource != nil && *p.roleSource == "scim"
		var customRoleIDStr *string
		if p.customRoleID.Valid {
			s := p.customRoleID.UUID.String()
			customRoleIDStr = &s
		}
		groupStrings := uuidStrings(p.groups)
		for _, gid := range p.groups {
			if g, ok := groupByID[gid]; !ok || !g.Eligible {
				gidStr := gid.String()
				blockers = append(blockers, UpgradePlanBlocker{
					Code:    "ineligible-scope-group",
					Message: "Assigned device group is not eligible as a protected access target.",
					UserID:  &uidStr,
					GroupID: &gidStr,
				})
			}
		}
		var lostCaps []string
		var resolutionPaths []string
		if isAdmin {
			lostCaps = slices.Clone(limitedAdminLossNames)
			if p.directoryManaged || isSCIM || dirAdminRisk {
				resolutionPaths = []string{"grant-fleet-wide-admin", "change-directory-mapping"}
			} else {
				resolutionPaths = []string{"grant-fleet-wide-admin", "replace-with-limited-administrator", "replace-with-other-role"}
			}
			blockers = append(blockers, UpgradePlanBlocker{
				Code:    "limited-admin",
				Message: "Limited Admin must be granted fleet-wide Admin or replaced with a narrower role before upgrading.",
				UserID:  &uidStr,
			})
		} else {
			lostCaps = []string{}
			resolutionPaths = []string{}
		}
		limitedPeople = append(limitedPeople, UpgradeLimitedPerson{
			UserID:                    uidStr,
			DisplayName:               p.displayName,
			DirectoryUsername:         p.directoryUsername,
			State:                     p.state,
			Removed:                   p.removed,
			Role:                      p.role,
			CustomRoleID:              customRoleIDStr,
			CustomRoleName:            p.customRoleName,
			RoleSource:                p.roleSource,
			DirectoryManaged:          p.directoryManaged,
			Scope:                     UpgradeScope{Kind: UpgradeScopeGroups, DeviceGroupIDs: groupStrings},
			EmptyLimit:                len(groupStrings) == 0,
			CarryOverAutomatically:    !p.removed && !isAdmin && !isSCIM,
			NeedsAdminResolution:      isAdmin,
			DirectoryAdminRestoreRisk: !p.removed && dirAdminRisk,
			MissingWinner:             memberEval.MissingWinner,
			MatchingMappings:          matches,
			LostCapabilities:          lostCaps,
			ResolutionPaths:           resolutionPaths,
		})
	}

	// Build mapping plans.
	mappingPlans := make([]UpgradeMappingPlan, 0, len(mappingMetas))
	savedGroupsIneligible := false
	for _, meta := range mappingMetas {
		assessment := eval.Mappings[meta.key]
		connStr := meta.key.ConnectionID.String()
		extID := meta.key.ExternalGroupID
		conflictSet := make(map[uuid.UUID]bool, len(assessment.ConflictingMemberIDs))
		for _, id := range assessment.ConflictingMemberIDs {
			conflictSet[id] = true
		}
		protectedSet := make(map[uuid.UUID]bool, len(assessment.ProtectedOwnerIDs))
		for _, id := range assessment.ProtectedOwnerIDs {
			protectedSet[id] = true
			uidStr := id.String()
			blockers = append(blockers, UpgradePlanBlocker{
				Code:            "protected-owner-in-mapping",
				Message:         "An Owner belongs to this directory group mapping and cannot be managed by directory role mappings.",
				UserID:          &uidStr,
				ConnectionID:    &connStr,
				ExternalGroupID: &extID,
			})
		}
		if assessment.MustSplit {
			blockers = append(blockers, UpgradePlanBlocker{
				Code:            "mapping-must-split",
				Message:         "Directory group mapping mixes members with incompatible scopes and must be split in the directory before confirming.",
				ConnectionID:    &connStr,
				ExternalGroupID: &extID,
			})
		}
		var savedScope *UpgradeScope
		proposedScope := mappingScopeToWire(assessment.SuggestedScope)
		if saved, ok := savedPlanScopes[meta.key]; ok {
			wire := mappingScopeToWire(saved)
			savedScope = &wire
			proposedScope = wire
			if saved.Limited {
				for _, gid := range saved.GroupIDs {
					if g, exists := groupByID[gid]; !exists || !g.Eligible {
						savedGroupsIneligible = true
					}
				}
			}
		}
		affected := []UpgradeMappingMember{}
		seenUsers := map[uuid.UUID]bool{}
		for _, uid := range usersByMapping[meta.key] {
			if seenUsers[uid] {
				continue
			}
			seenUsers[uid] = true
			p, exists := personByID[uid]
			if !exists {
				continue
			}
			winning := false
			for _, m := range matchesByUser[uid] {
				if m.key == meta.key && m.precedence == 1 {
					winning = true
					break
				}
			}
			if !winning && !protectedSet[uid] {
				continue
			}
			roleCopy := p.role
			groupStrings := uuidStrings(p.groups)
			affected = append(affected, UpgradeMappingMember{
				UserID:            uid.String(),
				DisplayName:       p.displayName,
				DirectoryUsername: p.directoryUsername,
				State:             p.state,
				CurrentRole:       &roleCopy,
				RoleSource:        p.roleSource,
				Limited:           p.limited,
				DeviceGroupIDs:    groupStrings,
				EmptyLimit:        p.limited && len(groupStrings) == 0,
				Winning:           winning,
				ProtectedOwner:    protectedSet[uid],
				Conflicting:       conflictSet[uid],
			})
		}
		slices.SortFunc(affected, func(a, b UpgradeMappingMember) int {
			switch {
			case a.UserID < b.UserID:
				return -1
			case a.UserID > b.UserID:
				return 1
			default:
				return 0
			}
		})
		splitReasons := assessment.SplitReasons
		if splitReasons == nil {
			splitReasons = []string{}
		}
		mappingPlans = append(mappingPlans, UpgradeMappingPlan{
			ConnectionID:    connStr,
			ExternalGroupID: extID,
			DisplayName:     meta.displayName,
			Role:            string(meta.role),
			NeedsDecision:   assessment.NeedsDecision,
			SavedScope:      savedScope,
			ProposedScope:   proposedScope,
			MustSplit:       assessment.MustSplit,
			SplitReasons:    splitReasons,
			AffectedMembers: affected,
		})
	}

	// Build role alternatives (Operator, Auditor, and live custom roles).
	alternatives := buildRoleAlternatives(liveRoles)

	// Determine confirmed and drifted flags.
	savedValid := planExists && planMatchesSnapshot && !savedGroupsIneligible && len(blockers) == 0 &&
		savedEval != nil &&
		len(savedEval.UnequalMemberIDs) == 0 &&
		len(savedEval.MissingWinnerIDs) == 0 &&
		len(savedEval.MissingDecisionKeys) == 0 &&
		len(savedEval.LimitedAdminMappingKeys) == 0
	drifted := planExists && !savedValid

	var confirmedByStr *string
	if confirmedBy.Valid {
		s := confirmedBy.UUID.String()
		confirmedByStr = &s
	}
	var confirmedAtUTC *time.Time
	if confirmedAt != nil {
		utc := confirmedAt.UTC()
		confirmedAtUTC = &utc
	}

	version, err := computeUpgradePlanVersion(
		currentSnapshotBytes,
		removedPeople,
		planExists,
		confirmedByStr,
		confirmedAtUTC,
		dormantLimits,
		deviceGroups,
		existingLimitedAdminID,
		conflictingLimitedAdminName,
		roleCatalogueFull,
	)
	if err != nil {
		return UpgradePlanView{}, upgradePlanRawState{}, ErrUnavailable
	}

	view := UpgradePlanView{
		Version:           version,
		PlanRequired:      planRequired,
		Confirmed:         savedValid,
		Drifted:           drifted,
		ReadyToConfirm:    planRequired && !savedValid && len(blockers) == 0,
		ConfirmedAt:       confirmedAtUTC,
		ConfirmedByUserID: confirmedByStr,
		LimitedAdministrator: UpgradeLimitedAdminRole{
			Name:              LimitedAdministratorRoleName,
			Capabilities:      limitedAdminCapStrings,
			ConflictingName:   conflictingLimitedAdminName,
			ExistingRoleID:    existingLimitedAdminID,
			RoleCatalogueFull: roleCatalogueFull,
			LostCapabilities:  limitedAdminLosses,
		},
		RoleAlternatives: alternatives,
		DeviceGroups:     deviceGroups,
		LimitedPeople:    limitedPeople,
		DormantLimits:    dormantLimits,
		MissingWinners:   missingWinners,
		Mappings:         mappingPlans,
		Blockers:         blockers,
	}
	raw := upgradePlanRawState{
		groups:     groupByID,
		mappings:   scimMappings,
		mappingSet: mappingSet,
		members:    memberInputs,
	}
	return view, raw, nil
}

func buildRoleAlternatives(liveRoles []liveRoleRow) []UpgradeRoleAlternative {
	alternatives := make([]UpgradeRoleAlternative, 0, 2+len(liveRoles))
	for _, preset := range []struct {
		role authz.Role
		name string
	}{
		{role: authz.Operator, name: "Operator"},
		{role: authz.Auditor, name: "Auditor"},
	} {
		caps := authz.Capabilities(preset.role)
		slices.Sort(caps)
		alternatives = append(alternatives, UpgradeRoleAlternative{
			Role:             string(preset.role),
			Name:             preset.name,
			DirectoryAllowed: true,
			Capabilities:     capabilityStrings(caps),
			LostCapabilities: adminLossesAgainst(caps),
		})
	}
	for _, live := range liveRoles {
		effective := authz.EffectiveCustomRoleSet(live.caps).Values()
		idStr := live.id.String()
		alternatives = append(alternatives, UpgradeRoleAlternative{
			Role:             string(authz.Custom),
			CustomRoleID:     &idStr,
			Name:             live.name,
			DirectoryAllowed: false,
			Capabilities:     capabilityStrings(effective),
			LostCapabilities: adminLossesAgainst(effective),
		})
	}
	return alternatives
}

func computeUpgradePlanVersion(
	snapshotJSON []byte,
	removedPeople []string,
	planExists bool,
	confirmedBy *string,
	confirmedAt *time.Time,
	dormant []UpgradeDormantLimit,
	groups []UpgradeDeviceGroup,
	existingRoleID *string,
	conflictingName bool,
	catalogueFull bool,
) (string, error) {
	var snapshotValue any
	if err := json.Unmarshal(snapshotJSON, &snapshotValue); err != nil {
		return "", err
	}
	type canonicalGroup struct {
		ID       string `json:"id"`
		Eligible bool   `json:"eligible"`
	}
	sortedGroups := make([]canonicalGroup, 0, len(groups))
	for _, g := range groups {
		sortedGroups = append(sortedGroups, canonicalGroup{ID: g.ID, Eligible: g.Eligible})
	}
	slices.SortFunc(sortedGroups, func(a, b canonicalGroup) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})
	type canonicalDormant struct {
		UserID   string   `json:"userId"`
		Reason   string   `json:"reason"`
		GroupIDs []string `json:"groupIds"`
	}
	canonicalDormants := make([]canonicalDormant, 0, len(dormant))
	for _, d := range dormant {
		canonicalDormants = append(canonicalDormants, canonicalDormant{
			UserID:   d.UserID,
			Reason:   d.Reason,
			GroupIDs: d.DeviceGroupIDs,
		})
	}
	var confirmedAtStr *string
	if confirmedAt != nil {
		formatted := confirmedAt.UTC().Format(time.RFC3339Nano)
		confirmedAtStr = &formatted
	}
	payload := struct {
		Snapshot        any                `json:"snapshot"`
		RemovedPeople   []string           `json:"removedPeople,omitempty"`
		PlanExists      bool               `json:"planExists"`
		ConfirmedBy     *string            `json:"confirmedBy"`
		ConfirmedAt     *string            `json:"confirmedAt"`
		Dormant         []canonicalDormant `json:"dormant"`
		Groups          []canonicalGroup   `json:"groups"`
		ExistingRoleID  *string            `json:"existingRoleId"`
		ConflictingName bool               `json:"conflictingName"`
		CatalogueFull   bool               `json:"catalogueFull"`
	}{
		Snapshot:        snapshotValue,
		RemovedPeople:   removedPeople,
		PlanExists:      planExists,
		ConfirmedBy:     confirmedBy,
		ConfirmedAt:     confirmedAtStr,
		Dormant:         canonicalDormants,
		Groups:          sortedGroups,
		ExistingRoleID:  existingRoleID,
		ConflictingName: conflictingName,
		CatalogueFull:   catalogueFull,
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func parseConfirmUpgradePlanRequest(req ConfirmUpgradePlanRequest) (map[scim.MappingKey]scim.MappingScope, error) {
	if !req.Confirmed || !validSHA256Hex(req.ExpectedVersion) {
		return nil, ErrInvalidInput
	}
	result := make(map[scim.MappingKey]scim.MappingScope, len(req.Mappings))
	for _, item := range req.Mappings {
		connID, err := canonicalUUID(item.ConnectionID)
		if err != nil || item.ExternalGroupID == "" {
			return nil, ErrInvalidInput
		}
		key := scim.MappingKey{ConnectionID: connID, ExternalGroupID: item.ExternalGroupID}
		if _, dup := result[key]; dup {
			return nil, ErrInvalidInput
		}
		scope, err := parseUpgradeScope(item.Scope)
		if err != nil {
			return nil, err
		}
		result[key] = scope
	}
	return result, nil
}

func parseUpgradeScope(scope UpgradeScope) (scim.MappingScope, error) {
	switch scope.Kind {
	case UpgradeScopeFleet:
		if scope.DeviceGroupIDs != nil {
			return scim.MappingScope{}, ErrInvalidInput
		}
		return scim.MappingScope{Limited: false}, nil
	case UpgradeScopeGroups:
		if scope.DeviceGroupIDs == nil {
			return scim.MappingScope{}, ErrInvalidInput
		}
		ids := make([]uuid.UUID, 0, len(scope.DeviceGroupIDs))
		seen := make(map[uuid.UUID]struct{}, len(scope.DeviceGroupIDs))
		for _, raw := range scope.DeviceGroupIDs {
			id, err := canonicalUUID(raw)
			if err != nil {
				return scim.MappingScope{}, ErrInvalidInput
			}
			if _, dup := seen[id]; dup {
				return scim.MappingScope{}, ErrInvalidInput
			}
			seen[id] = struct{}{}
			ids = append(ids, id)
		}
		return scim.MappingScope{Limited: true, GroupIDs: ids}.Normalise(), nil
	default:
		return scim.MappingScope{}, ErrInvalidInput
	}
}

func validateSubmittedPlan(raw upgradePlanRawState, submitted map[scim.MappingKey]scim.MappingScope) error {
	for key, scope := range submitted {
		if _, exists := raw.mappingSet[key]; !exists {
			return ErrUpgradePlanConflict
		}
		if scope.Limited {
			for _, gid := range scope.GroupIDs {
				g, ok := raw.groups[gid]
				if !ok || !g.Eligible {
					return ErrUpgradePlanConflict
				}
			}
		}
	}
	evaluated := scim.EvaluateDirectoryScopes(raw.mappings, raw.members, submitted)
	if len(evaluated.MissingDecisionKeys) > 0 ||
		len(evaluated.LimitedAdminMappingKeys) > 0 ||
		len(evaluated.UnequalMemberIDs) > 0 ||
		len(evaluated.MissingWinnerIDs) > 0 {
		return ErrUpgradePlanConflict
	}
	return nil
}

func mappingScopeToWire(scope scim.MappingScope) UpgradeScope {
	norm := scope.Normalise()
	if !norm.Limited {
		return UpgradeScope{Kind: UpgradeScopeFleet}
	}
	return UpgradeScope{Kind: UpgradeScopeGroups, DeviceGroupIDs: uuidStrings(norm.GroupIDs)}
}

func uuidStrings(ids []uuid.UUID) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, id.String())
	}
	return out
}

func capabilityStrings(caps []authz.Capability) []string {
	out := make([]string, 0, len(caps))
	for _, cap := range caps {
		out = append(out, string(cap))
	}
	return out
}

func validSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func classifyUpgradePlanError(err error) error {
	switch {
	case errors.Is(err, ErrInvalidInput),
		errors.Is(err, ErrForbidden),
		errors.Is(err, ErrUpgradePlanStale),
		errors.Is(err, ErrUpgradePlanConflict),
		errors.Is(err, ErrConflict),
		errors.Is(err, ErrUnavailable):
		return err
	default:
		return fmt.Errorf("%w: upgrade plan: %w", ErrUnavailable, err)
	}
}
