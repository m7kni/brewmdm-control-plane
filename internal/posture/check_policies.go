package posture

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// CheckPolicyGroup is one static group a check policy is assigned to. It
// carries the id and count only: a name is up to the device group name limit
// and can need six bytes an escape, so listing names per policy could pass the
// Owner API response bound. The console names a group from the device group
// directory.
type CheckPolicyGroup struct {
	ID string `json:"id"`
	// MemberCount is null when the reader holds fleet.read but not
	// device-groups.read: the policy is still shown, its counts are withheld.
	MemberCount *uint64 `json:"memberCount"`
}

// CheckPolicy is a named set of one platform's posture checks, assigned to
// static device groups. Devices in an assigned group are held to the union of
// their policies' checks; every other device keeps the platform default.
type CheckPolicy struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Platform string   `json:"platform"`
	Revision int      `json:"revision"`
	RuleIDs  []string `json:"ruleIds"`
	OSVersionBounds
	RestrictedBundleIDs   []string            `json:"restrictedBundleIds,omitempty"`
	GraceDays             int                 `json:"graceDays"`
	NotifyUserDuringGrace bool                `json:"notifyUserDuringGrace"`
	Groups                []CheckPolicyGroup  `json:"groups"`
	Retired               bool                `json:"retired"`
	CustomCheck           *InventoryCheck     `json:"customCheck,omitempty"`
	RemediationScript     *RemediationScript  `json:"remediationScript,omitempty"`
	RemediationSummary    *RemediationSummary `json:"remediationSummary,omitempty"`
	CreatedAt             time.Time           `json:"createdAt"`
	UpdatedAt             time.Time           `json:"updatedAt"`
}

// CheckPolicyRevision is one immutable revision of a check policy.
type CheckPolicyRevision struct {
	Revision int      `json:"revision"`
	Name     string   `json:"name"`
	RuleIDs  []string `json:"ruleIds"`
	OSVersionBounds
	RestrictedBundleIDs   []string           `json:"restrictedBundleIds,omitempty"`
	GraceDays             int                `json:"graceDays"`
	NotifyUserDuringGrace bool               `json:"notifyUserDuringGrace"`
	GroupIDs              []string           `json:"groupIds"`
	PlatformPolicyVersion int                `json:"platformPolicyVersion"`
	Retired               bool               `json:"retired"`
	ChangedBy             string             `json:"changedBy"`
	ChangedAt             time.Time          `json:"changedAt"`
	CustomCheck           *InventoryCheck    `json:"customCheck,omitempty"`
	RemediationScript     *RemediationScript `json:"remediationScript,omitempty"`
}

// CheckPolicyDetail is a policy with its revision history, newest first.
type CheckPolicyDetail struct {
	CheckPolicy
	History []CheckPolicyRevision `json:"history"`
}

// PlatformChecks lists the checks one platform offers a check policy.
type PlatformChecks struct {
	Platform string       `json:"platform"`
	Checks   []CheckEntry `json:"checks"`
}

// CheckEntry is one existing posture check.
type CheckEntry struct {
	ID        string `json:"id"`
	Fact      string `json:"fact"`
	Collected bool   `json:"collected"`
}

// CheckPolicyList is every check policy and the checks each platform offers.
type CheckPolicyList struct {
	Platforms []PlatformChecks `json:"platforms"`
	Policies  []CheckPolicy    `json:"policies"`
	// Limits echo the limits file so the console applies the bounds the server
	// does.
	Limits CheckPolicyLimits `json:"limits"`
}

// CheckPolicyLimits are the check policy bounds from the posture limits file.
type CheckPolicyLimits struct {
	NameMaxChars           uint64 `json:"nameMaxChars"`
	MaxChecks              uint64 `json:"maxChecks"`
	MaxGroups              uint64 `json:"maxGroups"`
	MaxPolicies            uint64 `json:"maxPolicies"`
	OSVersionMaxChars      uint64 `json:"osVersionMaxChars"`
	MaxGraceDays           uint64 `json:"maxGraceDays"`
	MaxRestrictedBundleIDs uint64 `json:"maxRestrictedBundleIds"`
	BundleIDMaxChars       uint64 `json:"bundleIdMaxChars"`
}

// ErrCheckPolicyLimit is a conflict: the live check policy limit is reached.
// It reaches the owner as the closed invalid-state response; the console
// reads the limit from the list and says so before the request is made.
var ErrCheckPolicyLimit = fmt.Errorf("%w: the check policy limit is reached", ErrConflict)

// CheckPolicyRequest defines a check policy. ExpectedRevision is zero when
// creating, else the revision the Owner edited; a mismatch is a conflict.
type CheckPolicyRequest struct {
	Name                  string
	Platform              string
	RuleIDs               []string
	GroupIDs              []string
	ExpectedRevision      int
	CustomCheck           *InventoryCheckInput `json:"customCheck"`
	RestrictedBundleIDs   []string             `json:"restrictedBundleIds"`
	GraceDays             int                  `json:"graceDays"`
	NotifyUserDuringGrace bool                 `json:"notifyUserDuringGrace"`
	RemediationScript     *RemediationScript   `json:"remediationScript,omitempty"`
	OSVersionBounds
}

// ErrCheckPolicyGroupNotStatic is a conflict: a check policy is assigned to
// static groups only, whose membership is an explicit list.
var ErrCheckPolicyGroupNotStatic = ErrCohortGroupNotStatic

func platformChecks() []PlatformChecks {
	var result []PlatformChecks
	for _, policy := range Policies() {
		entry := PlatformChecks{Platform: policy.Platform, Checks: []CheckEntry{}}
		for _, rule := range authoredChecks(policy).Rules {
			entry.Checks = append(entry.Checks, CheckEntry{ID: rule.ID, Fact: rule.Fact, Collected: rule.Collected})
		}
		result = append(result, entry)
	}
	return result
}

// validateCheckPolicy normalises the request: a trimmed name, the platform's
// known checks (unique, in platform order) and unique canonical group ids.
func (service *Service) validateCheckPolicy(request CheckPolicyRequest) (name string, rules []string, groupIDs []uuid.UUID, err error) {
	name = strings.TrimSpace(request.Name)
	if name == "" || uint64(utf8.RuneCountInString(name)) > service.limits.CheckPolicyNameMaxChars || // #nosec G115 -- a rune count is never negative.
		strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", nil, nil, ErrInvalidInput
	}
	policy, ok := PolicyFor(request.Platform)
	count := len(request.RuleIDs)
	if request.CustomCheck != nil {
		if request.Platform != MacOSPolicy.Platform && strings.HasPrefix(request.CustomCheck.Predicate.Fact, groups.CustomAttributeFactPrefix) {
			return "", nil, nil, ErrInvalidInput
		}
		count++
	}
	if !ok || count == 0 || uint64(count) > service.limits.CheckPolicyChecks || uint64(len(request.GroupIDs)) > service.limits.CheckPolicyGroups {
		return "", nil, nil, ErrInvalidInput
	}
	policy = authoredChecks(policy)
	chosen := map[string]bool{}
	for _, id := range request.RuleIDs {
		if !policy.RuleKnown(id) || chosen[id] {
			return "", nil, nil, ErrInvalidInput
		}
		chosen[id] = true
	}
	if request.GraceDays < 0 || uint64(request.GraceDays) > service.limits.CheckPolicyGraceMaximumDays ||
		request.NotifyUserDuringGrace && (request.Platform != MacOSPolicy.Platform || request.GraceDays == 0) ||
		!request.validOSVersionBounds(chosen[osCurrentRule], service.limits.CheckPolicyOSVersionMaxChars) ||
		!validRestrictedBundleIDs(request.RestrictedBundleIDs, chosen[restrictedAppsRule.ID], service.limits) {
		return "", nil, nil, ErrInvalidInput
	}
	if _, err := validateRemediationScript(request.Platform, request.RemediationScript); err != nil {
		return "", nil, nil, err
	}
	for _, rule := range policy.Rules {
		if chosen[rule.ID] {
			rules = append(rules, rule.ID)
		}
	}
	seen := map[uuid.UUID]bool{}
	for _, value := range request.GroupIDs {
		id, parseErr := canonicalUUID(value)
		if parseErr != nil || seen[id] {
			return "", nil, nil, ErrInvalidInput
		}
		seen[id] = true
		groupIDs = append(groupIDs, id)
	}
	sort.Slice(groupIDs, func(i, j int) bool { return groupIDs[i].String() < groupIDs[j].String() })
	return name, rules, groupIDs, nil
}

// lockStaticGroups locks the groups against a concurrent change and refuses an
// unknown group (not found) or a dynamic one (conflict).
func lockStaticGroups(ctx context.Context, tx pgx.Tx, ids []uuid.UUID) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT grp.id, EXISTS (SELECT 1 FROM device_group_rules rule WHERE rule.group_id = grp.id), grp.current_revision
 FROM device_groups grp WHERE grp.id = ANY($1::uuid[]) ORDER BY grp.id FOR SHARE`, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	found := 0
	for rows.Next() {
		var id uuid.UUID
		var dynamic bool
		var revision int64
		if err := rows.Scan(&id, &dynamic, &revision); err != nil {
			return err
		}
		if dynamic || revision < 1 {
			return ErrCheckPolicyGroupNotStatic
		}
		found++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if found != len(ids) {
		return ErrNotFound
	}
	return nil
}

func uniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func writeAssignment(ctx context.Context, tx pgx.Tx, policy uuid.UUID, groupIDs []uuid.UUID) error {
	if _, err := tx.Exec(ctx, `DELETE FROM compliance_check_policy_groups WHERE policy_id = $1`, policy); err != nil {
		return err
	}
	for _, group := range groupIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO compliance_check_policy_groups (policy_id, group_id) VALUES ($1, $2)`, policy, group); err != nil {
			return err
		}
	}
	return nil
}

func insertRevision(ctx context.Context, tx pgx.Tx, policy uuid.UUID, revision int, name, platform string, rules []string, groupIDs []uuid.UUID, bounds OSVersionBounds, graceDays int, restrictedBundleIDs []string, notifyUserDuringGrace, retired bool, actor uuid.UUID, now time.Time, custom *InventoryCheck) error {
	platformPolicy, _ := PolicyFor(platform)
	if groupIDs == nil {
		groupIDs = []uuid.UUID{}
	}
	if restrictedBundleIDs == nil {
		restrictedBundleIDs = []string{}
	}
	_, err := tx.Exec(ctx, `INSERT INTO compliance_check_policy_revisions (policy_id, revision, name, rule_ids, group_ids, platform_policy_version, retired, changed_by_user_id, changed_at, minimum_os_version, maximum_os_version, grace_days, custom_check, restricted_bundle_ids, notify_user_during_grace)
 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`, policy, revision, name, rules, groupIDs, platformPolicy.Version, retired, actor, now, bounds.MinimumOSVersion, bounds.MaximumOSVersion, graceDays, custom, restrictedBundleIDs, notifyUserDuringGrace)
	return err
}

// CheckPolicyCreation is a check policy that is being created: revision 1, by
// the Owner Actor, at the transaction's database time.
type CheckPolicyCreation struct {
	ID       uuid.UUID
	Name     string
	Revision int
	RuleIDs  []string
	Actor    uuid.UUID
	At       time.Time
}

// CreateCheckPolicy names a policy for one platform, picks its checks and
// assigns it to static groups. It is Owner-only and records revision 1.
func (service *Service) CreateCheckPolicy(ctx context.Context, session auth.Session, request CheckPolicyRequest) (CheckPolicy, error) {
	created, err := service.CreateCheckPolicyWith(ctx, session, request, nil)
	if err != nil {
		return CheckPolicy{}, err
	}
	return service.readCheckPolicy(ctx, session, created.ID)
}

// CreateCheckPolicyWith creates a check policy and calls record, when there is
// one, in the same transaction under the same Owner authority and the creation
// lock, so a caller can keep its own record of the policy or neither exists.
// Any error record returns refuses the creation. The result describes the
// committed creation, not the current policy from a separately authorised read.
func (service *Service) CreateCheckPolicyWith(ctx context.Context, session auth.Session, request CheckPolicyRequest, record func(context.Context, pgx.Tx, CheckPolicyCreation) error) (CheckPolicyCreation, error) {
	name, rules, groupIDs, err := service.validateCheckPolicy(request)
	if err != nil {
		return CheckPolicyCreation{}, err
	}
	parsedAction, err := validateRemediationScript(request.Platform, request.RemediationScript)
	if err != nil {
		return CheckPolicyCreation{}, err
	}
	var created CheckPolicyCreation
	err = service.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		if err := lockStaticGroups(ctx, tx, groupIDs); err != nil {
			return err
		}
		tokenUse, err := authorizeAndLockRemediationScript(ctx, tx, session, now, groupIDs, parsedAction, uuid.NullUUID{})
		if err != nil {
			return err
		}
		custom, err := service.prepareInventoryCheck(ctx, tx, request.CustomCheck, nil)
		if err != nil {
			return err
		}
		if custom != nil {
			rules = append(rules, custom.ID)
		}
		// Serialise creations so the live count and the insert cannot race.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('compliance_check_policies', 0))`); err != nil {
			return err
		}
		var live int64
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM compliance_check_policies WHERE retired_at IS NULL`).Scan(&live); err != nil {
			return err
		}
		if live >= 0 && uint64(live) >= service.limits.CheckPolicies {
			return ErrCheckPolicyLimit
		}
		id := uuid.New()
		if _, err := tx.Exec(ctx, `INSERT INTO compliance_check_policies (id, name, platform, current_revision, created_by_user_id, created_at, updated_at) VALUES ($1, $2, $3, 1, $4, $5, $5)`, id, name, request.Platform, actor, now); err != nil {
			if uniqueViolation(err) {
				return ErrConflict
			}
			return err
		}
		if err := insertRevision(ctx, tx, id, 1, name, request.Platform, rules, groupIDs, request.OSVersionBounds, request.GraceDays, request.RestrictedBundleIDs, request.NotifyUserDuringGrace, false, actor, now, custom); err != nil {
			return err
		}
		if err := insertRemediationScriptAction(ctx, tx, id, 1, parsedAction, tokenUse); err != nil {
			return err
		}
		if err := writeAssignment(ctx, tx, id, groupIDs); err != nil {
			return err
		}
		created = CheckPolicyCreation{ID: id, Name: name, Revision: 1, RuleIDs: rules, Actor: actor, At: now}
		if err := auth.RecordAgentResource(ctx, tx, id.String()); err != nil {
			return err
		}
		if record != nil {
			return record(ctx, tx, created)
		}
		return nil
	})
	if err != nil {
		return CheckPolicyCreation{}, err
	}
	return created, nil
}

// UpdateCheckPolicy replaces a policy's name, checks and groups as a new
// revision. The platform never changes. A stale ExpectedRevision is a conflict.
func (service *Service) UpdateCheckPolicy(ctx context.Context, session auth.Session, policyID string, request CheckPolicyRequest) (CheckPolicy, error) {
	id, err := canonicalUUID(policyID)
	if err != nil || request.ExpectedRevision < 1 {
		return CheckPolicy{}, ErrInvalidInput
	}
	err = service.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		var platform string
		var revision int
		var retired bool
		var prior *InventoryCheck
		err := tx.QueryRow(ctx, `SELECT policy.platform, policy.current_revision, policy.retired_at IS NOT NULL, revision.custom_check
 FROM compliance_check_policies policy JOIN compliance_check_policy_revisions revision ON revision.policy_id=policy.id AND revision.revision=policy.current_revision
 WHERE policy.id=$1 FOR UPDATE OF policy`, id).Scan(&platform, &revision, &retired, &prior)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if retired || revision != request.ExpectedRevision {
			return ErrConflict
		}
		request.Platform = platform
		name, rules, groupIDs, err := service.validateCheckPolicy(request)
		if err != nil {
			return err
		}
		parsedAction, err := validateRemediationScript(platform, request.RemediationScript)
		if err != nil {
			return err
		}
		if err := lockStaticGroups(ctx, tx, groupIDs); err != nil {
			return err
		}
		priorScript, err := priorRemediationScriptID(ctx, tx, id, revision)
		if err != nil {
			return err
		}
		tokenUse, err := authorizeAndLockRemediationScript(ctx, tx, session, now, groupIDs, parsedAction, priorScript)
		if err != nil {
			return err
		}
		custom, err := service.prepareInventoryCheck(ctx, tx, request.CustomCheck, prior)
		if err != nil {
			return err
		}
		if custom != nil {
			rules = append(rules, custom.ID)
		}
		next := revision + 1
		if _, err := tx.Exec(ctx, `UPDATE compliance_check_policies SET name = $2, current_revision = $3, updated_at = $4 WHERE id = $1`, id, name, next, now); err != nil {
			if uniqueViolation(err) {
				return ErrConflict
			}
			return err
		}
		if err := insertRevision(ctx, tx, id, next, name, platform, rules, groupIDs, request.OSVersionBounds, request.GraceDays, request.RestrictedBundleIDs, request.NotifyUserDuringGrace, false, actor, now, custom); err != nil {
			return err
		}
		if priorScript.Valid {
			if err := withdrawPolicyRemediationEpisodes(ctx, tx, id, revision, now); err != nil {
				return err
			}
		}
		if err := insertRemediationScriptAction(ctx, tx, id, next, parsedAction, tokenUse); err != nil {
			return err
		}
		if err := writeAssignment(ctx, tx, id, groupIDs); err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, id.String())
	})
	if err != nil {
		return CheckPolicy{}, err
	}
	return service.readCheckPolicy(ctx, session, id)
}

// RetireCheckPolicy ends a policy: its assignments are removed, so its groups'
// devices fall back to the platform default (or their other policies). The
// retirement is a revision, so the history stays.
func (service *Service) RetireCheckPolicy(ctx context.Context, session auth.Session, policyID string, expectedRevision int) (CheckPolicy, error) {
	id, err := canonicalUUID(policyID)
	if err != nil || expectedRevision < 1 {
		return CheckPolicy{}, ErrInvalidInput
	}
	err = service.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		var platform, name string
		var revision int
		var retired bool
		var rules, restrictedBundleIDs []string
		var bounds OSVersionBounds
		var graceDays int
		var notifyUserDuringGrace bool
		var custom *InventoryCheck
		err := tx.QueryRow(ctx, `SELECT policy.platform, policy.name, policy.current_revision, policy.retired_at IS NOT NULL, revision.rule_ids, revision.minimum_os_version, revision.maximum_os_version, revision.grace_days, revision.custom_check, revision.restricted_bundle_ids, revision.notify_user_during_grace
 FROM compliance_check_policies policy JOIN compliance_check_policy_revisions revision ON revision.policy_id = policy.id AND revision.revision = policy.current_revision
 WHERE policy.id = $1 FOR UPDATE OF policy`, id).Scan(&platform, &name, &revision, &retired, &rules, &bounds.MinimumOSVersion, &bounds.MaximumOSVersion, &graceDays, &custom, &restrictedBundleIDs, &notifyUserDuringGrace)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if retired || revision != expectedRevision {
			return ErrConflict
		}
		priorScript, err := priorRemediationScriptID(ctx, tx, id, revision)
		if err != nil {
			return err
		}
		if priorScript.Valid {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM managed_scripts WHERE id=$1 FOR SHARE`, priorScript.UUID); err != nil {
				return err
			}
		}
		next := revision + 1
		if _, err := tx.Exec(ctx, `UPDATE compliance_check_policies SET current_revision = $2, updated_at = $3, retired_at = $3 WHERE id = $1`, id, next, now); err != nil {
			return err
		}
		if err := insertRevision(ctx, tx, id, next, name, platform, rules, nil, bounds, graceDays, restrictedBundleIDs, notifyUserDuringGrace, true, actor, now, custom); err != nil {
			return err
		}
		if priorScript.Valid {
			if err := withdrawPolicyRemediationEpisodes(ctx, tx, id, revision, now); err != nil {
				return err
			}
		}
		if err := writeAssignment(ctx, tx, id, nil); err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, id.String())
	})
	if err != nil {
		return CheckPolicy{}, err
	}
	return service.readCheckPolicy(ctx, session, id)
}

const checkPolicyColumns = `SELECT policy.id, policy.name, policy.platform, policy.current_revision, revision.rule_ids,
 policy.retired_at IS NOT NULL, policy.created_at, policy.updated_at, revision.minimum_os_version, revision.maximum_os_version, revision.grace_days, revision.custom_check, revision.restricted_bundle_ids, revision.notify_user_during_grace
 FROM compliance_check_policies policy
 JOIN compliance_check_policy_revisions revision ON revision.policy_id = policy.id AND revision.revision = policy.current_revision`

func readCheckPolicies(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time, primary authz.Capability, where string, args ...any) ([]CheckPolicy, error) {
	rows, err := tx.Query(ctx, checkPolicyColumns+where+` ORDER BY policy.retired_at IS NOT NULL, lower(policy.name), policy.id`, args...)
	if err != nil {
		return nil, err
	}
	policies := []CheckPolicy{}
	for rows.Next() {
		var policy CheckPolicy
		var id uuid.UUID
		if err := rows.Scan(&id, &policy.Name, &policy.Platform, &policy.Revision, &policy.RuleIDs, &policy.Retired, &policy.CreatedAt, &policy.UpdatedAt, &policy.MinimumOSVersion, &policy.MaximumOSVersion, &policy.GraceDays, &policy.CustomCheck, &policy.RestrictedBundleIDs, &policy.NotifyUserDuringGrace); err != nil {
			rows.Close()
			return nil, err
		}
		policy.ID, policy.Groups = id.String(), []CheckPolicyGroup{}
		policy.CreatedAt, policy.UpdatedAt = policy.CreatedAt.UTC(), policy.UpdatedAt.UTC()
		policies = append(policies, policy)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	index := map[string]int{}
	ids := make([]uuid.UUID, 0, len(policies))
	for i, policy := range policies {
		index[policy.ID] = i
		ids = append(ids, uuid.MustParse(policy.ID))
	}
	if len(ids) == 0 {
		return policies, nil
	}
	assigned, err := tx.Query(ctx, `SELECT assignment.policy_id, grp.id FROM compliance_check_policy_groups assignment
 JOIN device_groups grp ON grp.id = assignment.group_id WHERE assignment.policy_id = ANY($1::uuid[]) ORDER BY lower(grp.name), grp.id`, ids)
	if err != nil {
		return nil, err
	}
	var groupIDs []uuid.UUID
	type link struct {
		policy string
		group  CheckPolicyGroup
	}
	var links []link
	for assigned.Next() {
		var policy, group uuid.UUID
		if err := assigned.Scan(&policy, &group); err != nil {
			assigned.Close()
			return nil, err
		}
		links = append(links, link{policy.String(), CheckPolicyGroup{ID: group.String()}})
		groupIDs = append(groupIDs, group)
	}
	assigned.Close()
	if err := assigned.Err(); err != nil {
		return nil, err
	}
	counts := map[uuid.UUID]uint64{}
	if len(groupIDs) > 0 {
		// A reader without device-groups.read still sees the policy; only the
		// counts are withheld. Any other failure is a real outage.
		if counts, err = groups.MemberCountsTx(ctx, tx, session, now, primary, groupIDs); err != nil {
			if !errors.Is(err, groups.ErrForbidden) {
				return nil, ErrUnavailable
			}
			counts = nil
		}
	}
	for _, item := range links {
		if counts != nil {
			count := counts[uuid.MustParse(item.group.ID)]
			item.group.MemberCount = &count
		}
		policies[index[item.policy]].Groups = append(policies[index[item.policy]].Groups, item.group)
	}
	actions, err := readPolicyRemediationActions(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	for i := range policies {
		policies[i].RemediationScript = actions[policies[i].ID]
	}
	summaries, err := readPolicyRemediationSummaries(ctx, tx, session, now, primary, policies)
	if err != nil {
		return nil, err
	}
	for i := range policies {
		if summary, ok := summaries[policies[i].ID]; ok {
			policies[i].RemediationSummary = summary
		}
	}
	return policies, nil
}

// ListCheckPolicies returns every check policy (live first) and the checks
// each platform offers.
func (service *Service) ListCheckPolicies(ctx context.Context, session auth.Session) (CheckPolicyList, error) {
	list := CheckPolicyList{Platforms: platformChecks(), Limits: CheckPolicyLimits{
		NameMaxChars: service.limits.CheckPolicyNameMaxChars, MaxChecks: service.limits.CheckPolicyChecks,
		MaxGroups: service.limits.CheckPolicyGroups, MaxPolicies: service.limits.CheckPolicies, OSVersionMaxChars: service.limits.CheckPolicyOSVersionMaxChars, MaxGraceDays: service.limits.CheckPolicyGraceMaximumDays,
		MaxRestrictedBundleIDs: service.limits.CheckPolicyRestrictedBundleIDs, BundleIDMaxChars: service.limits.CheckPolicyBundleIDMaxChars}}
	err := service.read(ctx, session, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
		var err error
		// Every live policy (bounded by the creation limit) and the newest
		// retired ones.
		list.Policies, err = readCheckPolicies(ctx, tx, session, now, authz.FleetRead, ` WHERE policy.retired_at IS NULL OR policy.id IN (SELECT retired.id FROM compliance_check_policies retired WHERE retired.retired_at IS NOT NULL ORDER BY retired.retired_at DESC, retired.id LIMIT $1)`, int64(service.limits.CheckPolicyRetiredListed)) // #nosec G115 -- the limits file bounds it below MaxInt32.
		return err
	})
	return list, err
}

func (service *Service) readCheckPolicy(ctx context.Context, session auth.Session, id uuid.UUID) (CheckPolicy, error) {
	var result CheckPolicy
	err := service.run(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if session.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, session, authz.IdentityManage, false, authz.FleetRead)
		} else {
			err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead)
		}
		if err != nil {
			return ErrForbidden
		}
		policies, err := readCheckPolicies(ctx, tx, session, now, authz.IdentityManage, " WHERE policy.id = $1", id)
		if err != nil {
			return err
		}
		if len(policies) != 1 {
			return ErrNotFound
		}
		result = policies[0]
		return nil
	})
	return result, err
}

// CheckPolicy reads one policy with its revision history.
func (service *Service) CheckPolicy(ctx context.Context, session auth.Session, policyID string) (CheckPolicyDetail, error) {
	id, err := canonicalUUID(policyID)
	if err != nil {
		return CheckPolicyDetail{}, ErrInvalidInput
	}
	var detail CheckPolicyDetail
	err = service.read(ctx, session, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
		policies, err := readCheckPolicies(ctx, tx, session, now, authz.FleetRead, " WHERE policy.id = $1", id)
		if err != nil {
			return err
		}
		if len(policies) != 1 {
			return ErrNotFound
		}
		detail.CheckPolicy, detail.History = policies[0], []CheckPolicyRevision{}
		revisionActions, err := readRevisionRemediationActions(ctx, tx, id)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT revision, name, rule_ids, group_ids, platform_policy_version, retired, changed_by_user_id, changed_at, minimum_os_version, maximum_os_version, grace_days, custom_check, restricted_bundle_ids, notify_user_during_grace
 FROM compliance_check_policy_revisions WHERE policy_id = $1 ORDER BY revision DESC LIMIT $2`, id, int64(service.limits.CheckPolicyHistory)) // #nosec G115 -- the limits file bounds it below MaxInt32.
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var item CheckPolicyRevision
			var groupIDs []uuid.UUID
			var by uuid.UUID
			if err := rows.Scan(&item.Revision, &item.Name, &item.RuleIDs, &groupIDs, &item.PlatformPolicyVersion, &item.Retired, &by, &item.ChangedAt, &item.MinimumOSVersion, &item.MaximumOSVersion, &item.GraceDays, &item.CustomCheck, &item.RestrictedBundleIDs, &item.NotifyUserDuringGrace); err != nil {
				return err
			}
			item.GroupIDs = []string{}
			for _, group := range groupIDs {
				item.GroupIDs = append(item.GroupIDs, group.String())
			}
			item.RemediationScript = revisionActions[item.Revision]
			item.ChangedBy, item.ChangedAt = by.String(), item.ChangedAt.UTC()
			detail.History = append(detail.History, item)
		}
		return rows.Err()
	})
	return detail, err
}

// readCheckPolicyAssignments returns, per enrolment, the live check policies
// of its platform that reach it through a static group's current membership.
// Membership is the cohort relation: direct enrolment members, and agent
// endpoint members through a verified, unambiguous correlation. A retired
// policy, a group that turned dynamic and a group with no revision assign
// nothing.
func readCheckPolicyAssignments(ctx context.Context, tx pgx.Tx, ids []uuid.UUID, platformOf map[uuid.UUID]string) (map[uuid.UUID][]CheckPolicyRef, error) {
	const members = cohortMembershipSQL + `, assigned_member AS (
 SELECT enrolment_id AS device_id, exception_id AS policy_id FROM member
)`
	return readCheckPolicyRefs(ctx, tx, members, ids, platformOf)
}

// Agent-only devices are already admitted by readAgentOnlyDevices. Their
// current direct endpoint membership needs no MDM identity or correlation.
func readAgentCheckPolicyAssignments(ctx context.Context, tx pgx.Tx, ids []uuid.UUID, platformOf map[uuid.UUID]string) (map[uuid.UUID][]CheckPolicyRef, error) {
	const members = `assigned_member AS (
 SELECT membership.endpoint_id AS device_id, live.id AS policy_id
 FROM live
 JOIN device_group_memberships membership ON membership.group_id = live.group_id AND membership.revision = live.group_revision
 WHERE membership.endpoint_id = ANY($1::uuid[])
)`
	return readCheckPolicyRefs(ctx, tx, members, ids, platformOf)
}

func readCheckPolicyRefs(ctx context.Context, tx pgx.Tx, members string, ids []uuid.UUID, platformOf map[uuid.UUID]string) (map[uuid.UUID][]CheckPolicyRef, error) {
	result := map[uuid.UUID][]CheckPolicyRef{}
	if len(ids) == 0 {
		return result, nil
	}
	// Each bound dates from the first revision in its uninterrupted run, not
	// the last edit or a change to the other bound. Dotted versions that only
	// differ by trailing zero components compare equal. Read the history once
	// per assigned policy, rather than once per member.
	rows, err := tx.Query(ctx, `WITH live AS (
  SELECT policy.id, grp.id AS group_id, grp.current_revision AS group_revision
  FROM compliance_check_policies policy
  JOIN compliance_check_policy_groups assignment ON assignment.policy_id = policy.id
  JOIN device_groups grp ON grp.id = assignment.group_id
  WHERE policy.retired_at IS NULL AND grp.current_revision > 0
  AND NOT EXISTS (SELECT 1 FROM device_group_rules rule WHERE rule.group_id = grp.id)
), `+members+`, assigned_policies AS MATERIALIZED (
 SELECT policy.id, policy.name, policy.platform, policy.current_revision, revision.rule_ids,
        revision.minimum_os_version, revision.maximum_os_version, revision.grace_days, revision.restricted_bundle_ids, revision.notify_user_during_grace, origin.minimum_since, origin.maximum_since
 FROM (SELECT DISTINCT policy_id FROM assigned_member) assigned
 JOIN compliance_check_policies policy ON policy.id = assigned.policy_id
 JOIN compliance_check_policy_revisions revision ON revision.policy_id = policy.id AND revision.revision = policy.current_revision
 LEFT JOIN LATERAL (
   SELECT max(first_revision.changed_at) FILTER (WHERE bound.is_minimum) AS minimum_since,
          max(first_revision.changed_at) FILTER (WHERE NOT bound.is_minimum) AS maximum_since
   FROM (VALUES (true, revision.minimum_os_version), (false, revision.maximum_os_version)) bound(is_minimum, version)
   JOIN compliance_check_policy_revisions first_revision ON first_revision.policy_id = revision.policy_id
   AND first_revision.revision = COALESCE((
     SELECT prior.revision
     FROM compliance_check_policy_revisions prior
     WHERE prior.policy_id = revision.policy_id AND prior.revision < revision.revision
     AND (prior.retired OR NOT ('os-current' = ANY(prior.rule_ids))
       OR regexp_replace(CASE WHEN bound.is_minimum THEN prior.minimum_os_version ELSE prior.maximum_os_version END, '(\.0)+$', '')
          <> regexp_replace(bound.version, '(\.0)+$', ''))
     ORDER BY prior.revision DESC LIMIT 1
   ), 0) + 1
   WHERE revision.grace_days > 0 AND bound.version <> '' AND 'os-current' = ANY(revision.rule_ids)
 ) origin ON true
)
SELECT DISTINCT member.device_id, policy.id, policy.name, policy.platform, policy.current_revision, policy.rule_ids,
       policy.minimum_os_version, policy.maximum_os_version, policy.grace_days, policy.restricted_bundle_ids, policy.notify_user_during_grace, policy.minimum_since, policy.maximum_since
FROM assigned_member member JOIN assigned_policies policy ON policy.id = member.policy_id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var device, id uuid.UUID
		var platform string
		var ref CheckPolicyRef
		var minimumSince, maximumSince pgtype.Timestamptz
		if err := rows.Scan(&device, &id, &ref.Name, &platform, &ref.Revision, &ref.RuleIDs, &ref.MinimumOSVersion, &ref.MaximumOSVersion, &ref.GraceDays, &ref.RestrictedBundleIDs, &ref.NotifyUserDuringGrace, &minimumSince, &maximumSince); err != nil {
			return nil, err
		}
		if minimumSince.Valid {
			ref.minimumSince = minimumSince.Time.UTC()
		}
		if maximumSince.Valid {
			ref.maximumSince = maximumSince.Time.UTC()
		}
		if platformOf[device] != platform {
			continue
		}
		ref.ID = id.String()
		result[device] = append(result[device], ref)
	}
	return result, rows.Err()
}
