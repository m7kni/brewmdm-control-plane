package posture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/fleettrends"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var (
	ErrInvalidInput = errors.New("posture request is invalid")
	ErrForbidden    = errors.New("posture authority is unavailable")
	ErrNotFound     = errors.New("posture device is not available")
	ErrConflict     = errors.New("posture exception conflicts with its current state")
	// ErrRuleNotApplicable is a conflict: the rule does not apply to this
	// device, so there is nothing to set aside. It reaches the owner as the
	// closed invalid-state response.
	ErrRuleNotApplicable = fmt.Errorf("%w: the rule is not applicable to this device", ErrConflict)
	ErrUnavailable       = errors.New("posture service is unavailable")
	// ErrCohortGroupNotStatic is a conflict: a cohort exception names a
	// static group only, so its pinned membership cannot drift. It reaches the
	// owner as the closed invalid-state response.
	ErrCohortGroupNotStatic = fmt.Errorf("%w: the group is not a static group with a revision", ErrConflict)
)

// Device is a managed device's identity and evaluated posture. An agent-only
// device has no EnrolmentID. For an enrolled device, the
// correlated agent device, when one is verified, is shown so
// the console can link to it. A Mac's Homebrew health rules read that agent's
// facts only when the agent is active and correlated to no other device
// channel (see HomebrewObservations); its other facts take no part.
type Device struct {
	*inventory.DeviceNames
	EnrolmentID       string  `json:"enrolmentId"`
	DeviceID          *string `json:"deviceId"`
	Platform          string  `json:"platform"`
	ModelFamily       *string `json:"modelFamily"`
	OSVersion         *string `json:"osVersion"`
	Verdict           Verdict `json:"verdict"`
	RemediationStatus string  `json:"remediationStatus,omitempty"`
	// AuthenticatedOSVersion is available only while the current-generation
	// OS observation is fresh at the verdict's snapshot time. OSVersion is
	// inventory and may persist without such an observation.
	AuthenticatedOSVersion *string `json:"-"`
}

// Counts are disjoint: every device is in exactly one.
type Counts struct {
	Compliant       int `json:"compliant"`
	NonCompliant    int `json:"nonCompliant"`
	Stale           int `json:"stale"`
	Unknown         int `json:"unknown"`
	EvaluationError int `json:"evaluationError"`
}

func (counts *Counts) add(state State) {
	switch state {
	case StateCompliant:
		counts.Compliant++
	case StateNonCompliant:
		counts.NonCompliant++
	case StateStale:
		counts.Stale++
	case StateEvaluationError:
		counts.EvaluationError++
	default:
		counts.Unknown++
	}
}

// FleetView is one page of the MDM device enrolments that have a policy, by
// enrolment id. NextCursor starts the next page, and Complete is false while
// there is one. Counts cover every such enrolment, listed or not; only the
// first page has them.
type FleetView struct {
	AsOf       time.Time `json:"asOf"`
	Complete   bool      `json:"complete"`
	NextCursor *string   `json:"nextCursor"`
	Counts     *Counts   `json:"counts"`
	Policies   []Policy  `json:"policies"`
	// CheckPolicies is the table of check policies (name and revision) the
	// listed devices were evaluated under, each once; a device's verdict
	// refers to entries by index.
	CheckPolicies  []AppliedPolicy       `json:"checkPolicies"`
	IOSUpdateDelay IOSUpdateDelaySetting `json:"iosUpdateDelay"`
	// MacOSUpdateDelay is the Owner's macOS update delay, the same shape.
	MacOSUpdateDelay UpdateDelaySetting `json:"macosUpdateDelay"`
	Devices          []Device           `json:"devices"`
	// CohortExceptions is every cohort exception ever granted, newest first,
	// at most the limits file's exception history.
	CohortExceptions []CohortExceptionRecord `json:"cohortExceptions"`
	DailyHistory     *fleettrends.History    `json:"dailyHistory,omitempty"`
	// Limits are the periods every listed verdict was judged under.
	Limits Limits `json:"-"`
}

// CohortExceptionRecord is one cohort exception with its whole history state.
// GroupName is the pinned revision's name snapshot, shown so the Owner can tell
// cohorts apart; the exception is bound to the group id and the group revision
// current when it was granted. GroupChanged is true once the group has a later
// revision or a dynamic rule: the exception then no longer applies to any
// device, and an Owner re-grants it to continue.
type CohortExceptionRecord struct {
	ID            string     `json:"id"`
	GroupID       string     `json:"groupId"`
	GroupName     string     `json:"groupName"`
	GroupRevision int64      `json:"groupRevision"`
	GroupChanged  bool       `json:"groupChanged"`
	PolicyID      string     `json:"policyId"`
	RuleID        string     `json:"ruleId"`
	GrantedBy     string     `json:"grantedBy"`
	GrantedAt     time.Time  `json:"grantedAt"`
	ExpiresAt     time.Time  `json:"expiresAt"`
	RevokedBy     *string    `json:"revokedBy"`
	RevokedAt     *time.Time `json:"revokedAt"`
	// State is active, expired or revoked at the read's database time.
	State string `json:"state"`
}

// CohortGrantRequest asks for one rule of one policy to be set aside for every
// member of one device group until ExpiresAt, which must be in the future and
// within the limits file's maximum.
type CohortGrantRequest struct {
	GroupID       string
	GroupRevision int64
	PolicyID      string
	RuleID        string
	ExpiresAt     time.Time
}

// CohortPreview is the revision the Owner is about to grant and the distinct
// MDM enrolments covered by the very same membership relation as evaluation.
type CohortPreview struct {
	GroupID       string `json:"groupId"`
	GroupRevision int64  `json:"groupRevision"`
	MemberCount   int64  `json:"memberCount"`
}

func (service *Service) PreviewCohort(ctx context.Context, session auth.Session, groupID string) (CohortPreview, error) {
	group, err := canonicalUUID(groupID)
	if err != nil {
		return CohortPreview{}, ErrInvalidInput
	}
	preview := CohortPreview{GroupID: groupID}
	err = service.read(ctx, session, func(ctx context.Context, tx pgx.Tx, _ time.Time) error {
		var dynamic bool
		err := tx.QueryRow(ctx, `SELECT current_revision, EXISTS (SELECT 1 FROM device_group_rules WHERE group_id = grp.id) FROM device_groups grp WHERE id = $1`, group).Scan(&preview.GroupRevision, &dynamic)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if dynamic || preview.GroupRevision < 1 {
			return ErrCohortGroupNotStatic
		}
		return tx.QueryRow(ctx, `WITH live AS (SELECT $2::uuid AS id, $2::uuid AS group_id, $3::bigint AS group_revision), `+cohortMembershipSQL+`
SELECT count(DISTINCT enrolment_id) FROM member`, []uuid.UUID(nil), group, preview.GroupRevision).Scan(&preview.MemberCount)
	})
	return preview, err
}

// ExceptionRecord is one exception with its whole history state.
type ExceptionRecord struct {
	ID        string     `json:"id"`
	PolicyID  string     `json:"policyId"`
	RuleID    string     `json:"ruleId"`
	GrantedBy string     `json:"grantedBy"`
	GrantedAt time.Time  `json:"grantedAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	RevokedBy *string    `json:"revokedBy"`
	RevokedAt *time.Time `json:"revokedAt"`
	// State is active, expired or revoked at the read's database time.
	State string `json:"state"`
}

// DeviceView is one device's posture with every exception ever granted on it
// under its current policy, newest first.
type DeviceView struct {
	AsOf       time.Time         `json:"asOf"`
	Device     Device            `json:"device"`
	Policy     Policy            `json:"policy"`
	Exceptions []ExceptionRecord `json:"exceptions"`
	// CheckPolicies is the table the verdict's appliedPolicies and every
	// rule's sources refer to by index.
	CheckPolicies      []AppliedPolicy                         `json:"checkPolicies"`
	InvalidDeclaration *statusfacts.InvalidDeclarationEvidence `json:"invalidDeclaration,omitempty"`
	CommandLineTools   *CommandLineToolsEvidence               `json:"commandLineTools,omitempty"`
	Remediations       []RemediationEpisode                    `json:"remediations,omitempty"`
	// Limits are the periods the verdict was judged under.
	Limits Limits `json:"-"`
}

// GrantRequest asks for one rule to be set aside on one device until
// ExpiresAt, which must be in the future and within the limits file's maximum.
type GrantRequest struct {
	EnrolmentID string
	RuleID      string
	ExpiresAt   time.Time
}

// RuleSwitch is one policy rule's Owner switch position after a change.
type RuleSwitch struct {
	PolicyID    string    `json:"policyId"`
	RuleID      string    `json:"ruleId"`
	SwitchedOff bool      `json:"switchedOff"`
	ChangedBy   string    `json:"changedBy"`
	ChangedAt   time.Time `json:"changedAt"`
}

// UpdateDelaySetting is one platform's Owner-set update delay (iOS and iPadOS,
// or macOS): the number of whole days a release must have been posted before a
// device of that platform is expected to run it. DelayDays is nil while no
// delay is set, and that platform's os-current is then unknown
// (reference-missing): no delay is ever assumed. ChangedBy and ChangedAt are
// nil until an Owner first sets it. MaximumDays is the limits file's bound,
// echoed so the console shows what the server applies.
type UpdateDelaySetting struct {
	DelayDays   *int       `json:"delayDays"`
	ChangedBy   *string    `json:"changedBy"`
	ChangedAt   *time.Time `json:"changedAt"`
	MaximumDays int        `json:"maximumDays"`
}

// IOSUpdateDelaySetting is the iOS and iPadOS update delay.
type IOSUpdateDelaySetting = UpdateDelaySetting

type Service struct {
	pool   *pgxpool.Pool
	limits adminapi.PostureLimits
}

func NewService(pool *pgxpool.Pool, limits adminapi.PostureLimits) (*Service, error) {
	if pool == nil || limits.FactMaxAge <= 0 || limits.OfflineNonCompliant <= 0 || limits.ExceptionMaximum <= 0 || limits.FleetDevices == 0 || limits.ExceptionHistory == 0 || limits.OperationTimeout <= 0 || limits.NotificationSweep <= 0 || limits.IOSUpdateDelayMaximumDays == 0 || limits.IOSUpdateDelayMaximumDays >= math.MaxInt32 || limits.MacOSUpdateDelayMaximumDays == 0 || limits.MacOSUpdateDelayMaximumDays >= math.MaxInt32 || limits.CatalogueMaxAge <= 0 || limits.CheckPolicyNameMaxChars == 0 || limits.CheckPolicyChecks == 0 || limits.CheckPolicyGroups == 0 || limits.CheckPolicies == 0 || limits.CheckPolicyRetiredListed == 0 || limits.CheckPolicyHistory == 0 || limits.CheckPolicyOSVersionMaxChars == 0 || limits.CheckPolicies >= math.MaxInt32 || limits.CheckPolicyRetiredListed >= math.MaxInt32 || limits.CheckPolicyHistory >= math.MaxInt32 {
		return nil, errors.New("posture service requires a pool and its limits")
	}
	return &Service{pool: pool, limits: limits}, nil
}

// SweepInterval is how often the server's posture sweep runs, from the limits.
func (service *Service) SweepInterval() time.Duration { return service.limits.NotificationSweep }

// readLimits reads the fleet's evidence age and offline deadline in the
// caller's snapshot, both in one query, so a verdict is judged under one saved
// policy. A read that fails fails the whole evaluation: a verdict is never
// judged against a bound an administrator may have changed.
func readLimits(ctx context.Context, tx pgx.Tx) (Limits, error) {
	evidence, offline := runtimesettings.ComplianceEvidenceMaximumAgeSeconds, runtimesettings.ComplianceOfflineDeadlineSeconds
	source, err := runtimesettings.NewStore(nil, runtimesettings.Shipped).ReadInTx(ctx, tx, evidence.Key(), offline.Key())
	if err != nil {
		return Limits{}, err
	}
	factMaxAge, offlineNonCompliant, err := runtimesettings.GetOrdered(ctx, source, evidence, offline)
	if err != nil {
		return Limits{}, err
	}
	return Limits{FactMaxAge: runtimesettings.Seconds(factMaxAge), OfflineNonCompliant: runtimesettings.Seconds(offlineNonCompliant)}, nil
}

func (service *Service) run(ctx context.Context, options pgx.TxOptions, operation func(context.Context, pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, service.limits.OperationTimeout)
	defer cancel()
	err := store.WithTx(ctx, service.pool, options, func(tx pgx.Tx) error { return operation(ctx, tx) })
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound), errors.Is(err, ErrConflict):
		return err
	default:
		return ErrUnavailable
	}
}

// read runs a read-only repeatable-read snapshot under fleet.read.
func (service *Service) read(ctx context.Context, session auth.Session, operation func(context.Context, pgx.Tx, time.Time) error) error {
	return service.run(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(ctx context.Context, tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead); err != nil {
			return ErrForbidden
		}
		return operation(ctx, tx, now)
	})
}

// write requires an Owner or Admin with identity.manage, or their admitted grant.
func (service *Service) write(ctx context.Context, session auth.Session, operation func(context.Context, pgx.Tx, uuid.UUID, time.Time) error) error {
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return ErrForbidden
	}
	return service.run(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(ctx context.Context, tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if session.AgentGrant != nil {
			if err := requirePostureAgent(ctx, tx, session); err != nil {
				return err
			}
			if err := operation(ctx, tx, actor, now); err != nil {
				return err
			}
			return requirePostureAgent(ctx, tx, session)
		}
		if err := auth.RequireRoutineSessionCapability(ctx, tx, actor, sid, now, authz.IdentityManage); err != nil {
			return ErrForbidden
		}
		if err := auth.RequireNativeAdministrativeSession(ctx, tx, actor, sid, now); err != nil {
			return ErrForbidden
		}
		return operation(ctx, tx, actor, now)
	})
}

func requirePostureAgent(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	err := auth.RequireAgentGrant(ctx, tx, session, authz.IdentityManage, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

func (service *Service) writeUpdateDelay(ctx context.Context, session auth.Session, operation func(context.Context, pgx.Tx, uuid.UUID, time.Time) error) error {
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil {
		return ErrForbidden
	}
	return service.run(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(ctx context.Context, tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if session.AgentGrant != nil {
			if err := requireUpdateDelayAgent(ctx, tx, session, now); err != nil {
				return err
			}
			if err := operation(ctx, tx, actor, now); err != nil {
				return err
			}
			return requireUpdateDelayAgent(ctx, tx, session, now)
		}
		if err := auth.RequireFleetSessionCapability(ctx, tx, actor, sid, now, authz.OperationsCreate, true); err != nil {
			return ErrForbidden
		}
		return operation(ctx, tx, actor, now)
	})
}

func requireUpdateDelayAgent(ctx context.Context, tx pgx.Tx, session auth.Session, now time.Time) error {
	actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.OperationsCreate, auth.LockShare)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("posture.update-delay.write", authz.OperationsCreate))
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

type deviceRow struct {
	enrolment   uuid.UUID
	lastSeen    time.Time
	platform    string
	modelFamily *string
	osVersion   *string
	// productType is the device's model identifier (for example iPhone15,2).
	productType *string
	// osWitness is the bound OS version observation: present only while it
	// names the device's current version under its current authentication
	// generation. A legacy scalar version with no witness is unknown.
	osWitness *OSVersionFact
	// agent is the active agent endpoint whose Homebrew facts the Mac's
	// Homebrew rules read: verified for this channel and
	// to no other. Absent otherwise.
	agent pgtype.UUID
}

const eligibleEnrolment = `enrolment.user_channel_id IS NULL AND enrolment.enabled AND NOT enrolment.checked_out
 AND device.platform = ANY($1::text[])`

// IsDeviceEnrolment applies the direct posture row's eligibility in an already
// authorised snapshot. It does not depend on agent correlation or fleet bounds.
func IsDeviceEnrolment(ctx context.Context, tx pgx.Tx, id uuid.UUID) (bool, error) {
	var eligible bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
 SELECT 1 FROM mdm_enrolments enrolment
 JOIN mdm_devices device ON device.device_channel_id = enrolment.device_channel_id
 WHERE `+eligibleEnrolment+` AND enrolment.id = $2
)`, policyPlatforms(), id).Scan(&eligible)
	return eligible, err
}

const unambiguousCorrelation = `correlation.status = 'verified'
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
  WHERE other.agent_device_id = correlation.agent_device_id AND other.id <> correlation.id AND other.status IN ('verified', 'high'))`

// Use the same contact evidence as the enrolment record: check-in or the
// authenticated command-channel contact, whichever the device made last.
const deviceColumns = `SELECT enrolment.id AS enrolment_id, GREATEST(enrolment.last_seen_at, conn.last_connect_at), device.platform, device.model_family, device.os_version,
 device.model_identifier, observation.os_version AS observed_os_version, observation.observed_at,
 (SELECT correlation.agent_device_id FROM mdm_agent_device_correlations correlation
  JOIN managed_endpoints endpoint ON endpoint.id = correlation.agent_device_id AND endpoint.status = 'active'
  WHERE correlation.device_channel_id = enrolment.device_channel_id AND ` + unambiguousCorrelation + `) AS agent_id
 FROM mdm_enrolments enrolment
 JOIN mdm_devices device ON device.device_channel_id = enrolment.device_channel_id
 LEFT JOIN mdm_enrolment_connects conn ON conn.enrolment_id = enrolment.id
 LEFT JOIN mdm_device_os_observations observation ON observation.device_channel_id = device.device_channel_id
  AND observation.os_version = device.os_version AND observation.authentication_generation = device.authentication_generation
 WHERE ` + eligibleEnrolment

// Narrow the candidates before joining contact and agent evidence.
// Only the verified agent_id returned by the fleet read can match.
const selectedDeviceColumns = `SELECT * FROM (` + deviceColumns + `
 AND (enrolment.id = ANY($2::uuid[]) OR enrolment.device_channel_id IN (
   SELECT device_channel_id FROM mdm_agent_device_correlations WHERE agent_device_id = ANY($3::uuid[])
 ))
 AND ($4::uuid IS NULL OR enrolment.id > $4)
 ) eligible
 WHERE enrolment_id = ANY($2) OR agent_id = ANY($3)
 ORDER BY enrolment_id`

func policyPlatforms() []string {
	policies := Policies()
	platforms := make([]string, 0, len(policies))
	for _, policy := range policies {
		platforms = append(platforms, policy.Platform)
	}
	return platforms
}

func scanDevices(rows pgx.Rows) ([]deviceRow, error) {
	defer rows.Close()
	var result []deviceRow
	for rows.Next() {
		var row deviceRow
		var witnessVersion *string
		var witnessAt *time.Time
		if err := rows.Scan(&row.enrolment, &row.lastSeen, &row.platform, &row.modelFamily, &row.osVersion, &row.productType, &witnessVersion, &witnessAt, &row.agent); err != nil {
			return nil, err
		}
		if witnessVersion != nil && witnessAt != nil {
			row.osWitness = &OSVersionFact{Version: *witnessVersion, ObservedAt: witnessAt.UTC()}
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

// The posture inventory inputs all come from SecurityInfo. Inventory rows
// survive Authenticate, which clears the queue and its results. Admit a row
// only if its exact command is acknowledged on the enrolment's current queue.
var securityInfoPaths = []string{securityInfoSIP, securityInfoFileVault, statusfacts.FirewallInventoryPath, securityInfoPasscodePresent, securityInfoPasscodeCompliant}

// switchSet holds the recorded switch positions (true is switched off), by
// policy then rule. A rule with no entry has its shipped position.
type switchSet map[string]map[string]bool

// readSwitches reads every recorded switch position in the caller's snapshot.
func readSwitches(ctx context.Context, tx pgx.Tx) (switchSet, error) {
	rows, err := tx.Query(ctx, `SELECT policy_id, rule_id, switched_off FROM posture_rule_switches`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	switches := switchSet{}
	for rows.Next() {
		var policyID, ruleID string
		var switchedOff bool
		if err := rows.Scan(&policyID, &ruleID, &switchedOff); err != nil {
			return nil, err
		}
		if switches[policyID] == nil {
			switches[policyID] = map[string]bool{}
		}
		switches[policyID][ruleID] = switchedOff
	}
	return switches, rows.Err()
}

// apply returns a copy of the policy with its switched-off rules marked. The
// package's policy definitions are never changed.
func (switches switchSet) apply(policy Policy) Policy {
	rules := make([]Rule, len(policy.Rules))
	copy(rules, policy.Rules)
	for i := range rules {
		position, recorded := switches[policy.ID][rules[i].ID]
		if !recorded {
			position = rules[i].DefaultOff
		}
		rules[i].SwitchedOff = position
	}
	policy.Rules = rules
	return policy
}

func (switches switchSet) policies() []Policy {
	policies := Policies()
	for i := range policies {
		policies[i] = authoredChecks(switches.apply(policies[i]))
	}
	return policies
}

// policyByID returns the policy a switch or exception names.
func policyByID(policyID string) (Policy, bool) {
	for _, policy := range Policies() {
		if policy.ID == policyID {
			return policy, true
		}
	}
	return Policy{}, false
}

// osCurrency holds the reference inputs shared by one platform in a read.
type osCurrency struct {
	catalogue  *softwareupdate.Catalogue
	delay      *int
	delaySetAt *time.Time
	family     string
}

// readIOSUpdateDelay reads the Owner's iOS update delay in the caller's
// snapshot.
func (service *Service) readIOSUpdateDelay(ctx context.Context, tx pgx.Tx) (IOSUpdateDelaySetting, error) {
	setting := IOSUpdateDelaySetting{MaximumDays: int(service.limits.IOSUpdateDelayMaximumDays)} // #nosec G115 -- NewService bounds the maximum below MaxInt32.
	var changedBy pgtype.UUID
	var changedAt pgtype.Timestamptz
	if err := tx.QueryRow(ctx, `SELECT delay_days, changed_by, changed_at FROM posture_ios_update_settings WHERE singleton`).Scan(&setting.DelayDays, &changedBy, &changedAt); err != nil {
		return IOSUpdateDelaySetting{}, err
	}
	if changedBy.Valid {
		id := uuid.UUID(changedBy.Bytes).String()
		setting.ChangedBy = &id
	}
	if changedAt.Valid {
		at := changedAt.Time.UTC()
		setting.ChangedAt = &at
	}
	return setting, nil
}

// readMacOSUpdateDelay reads the Owner's macOS update delay in the caller's
// snapshot.
func (service *Service) readMacOSUpdateDelay(ctx context.Context, tx pgx.Tx) (UpdateDelaySetting, error) {
	setting := UpdateDelaySetting{MaximumDays: int(service.limits.MacOSUpdateDelayMaximumDays)} // #nosec G115 -- NewService bounds the maximum below MaxInt32.
	var changedBy pgtype.UUID
	var changedAt pgtype.Timestamptz
	if err := tx.QueryRow(ctx, `SELECT delay_days, changed_by, changed_at FROM posture_macos_update_settings WHERE singleton`).Scan(&setting.DelayDays, &changedBy, &changedAt); err != nil {
		return UpdateDelaySetting{}, err
	}
	if changedBy.Valid {
		id := uuid.UUID(changedBy.Bytes).String()
		setting.ChangedBy = &id
	}
	if changedAt.Valid {
		at := changedAt.Time.UTC()
		setting.ChangedAt = &at
	}
	return setting, nil
}

func (service *Service) readIOSCurrency(ctx context.Context, tx pgx.Tx, now time.Time) (osCurrency, error) {
	catalogue, err := softwareupdate.ReadCurrentIOSCatalogue(ctx, tx, now, service.limits.CatalogueMaxAge)
	if err != nil {
		return osCurrency{}, err
	}
	setting, err := service.readIOSUpdateDelay(ctx, tx)
	if err != nil {
		return osCurrency{}, err
	}
	return osCurrency{catalogue: catalogue, delay: setting.DelayDays, delaySetAt: setting.ChangedAt, family: "iOS"}, nil
}

// readMacOSCurrency reads the macOS releases of the same current, age-bound
// catalogue snapshot iOS uses and the Owner's macOS update delay.
func (service *Service) readMacOSCurrency(ctx context.Context, tx pgx.Tx, now time.Time) (osCurrency, error) {
	catalogue, err := softwareupdate.ReadCurrentMacOSCurrencyCatalogue(ctx, tx, now, service.limits.CatalogueMaxAge)
	if err != nil {
		return osCurrency{}, err
	}
	setting, err := service.readMacOSUpdateDelay(ctx, tx)
	if err != nil {
		return osCurrency{}, err
	}
	return osCurrency{catalogue: catalogue, delay: setting.DelayDays, delaySetAt: setting.ChangedAt, family: "macOS"}, nil
}

// observe compares the OS witness to configured bounds, the catalogue floor,
// or both. A missing witness is no observation. A missing catalogue floor is
// recorded only when a policy needs it.
func (currency *osCurrency) observe(rule *Rule, hardware *string, witness *OSVersionFact, subject *Subject, now time.Time, factMaxAge time.Duration) error {
	floor := ""
	var first time.Time
	var observations []Observation
	fixed := rule.osBounds.MinimumOSVersion != ""
	if fixed {
		observations = boundedOSObservation(witness, rule.osBounds)
	}
	if !fixed || rule.alsoRequiresOSCurrency {
		if currency != nil && currency.catalogue != nil && currency.delay != nil && hardware != nil {
			version := ""
			if rule.graceDays > 0 && witness != nil {
				version = witness.Version
			}
			floor, first = currency.catalogue.CurrencyFloorForReport(currency.family, *hardware, *currency.delay, now, version)
		}
		if floor == "" {
			subject.ReferenceMissing = append(subject.ReferenceMissing, rule.ID)
		}
	}
	if fixed && floor != "" {
		rule.catalogueMinimumOS = floor
		bounds := rule.osBounds.intersect(OSVersionBounds{MinimumOSVersion: floor})
		observations = boundedOSObservation(witness, bounds)
	} else if floor != "" {
		observations = OSCurrencyObservation(witness, floor)
	}
	if len(observations) == 0 {
		return nil
	}
	if !first.IsZero() {
		// The release is required only under the delay in force. Where the
		// current setting cannot be timed, use this observed evaluation.
		if currency.delaySetAt == nil || currency.delaySetAt.After(now) {
			first = now
		} else if currency.delaySetAt.After(first) {
			first = *currency.delaySetAt
		}
		if first.Before(observations[0].ObservedAt) {
			first = observations[0].ObservedAt
		}
	}
	// The rule first fails when any required bound fails. A bound cannot
	// fail before both the report and the requirement exist. Do not change
	// the observation time or re-time a failure the sweep already recorded.
	if recorded := subject.FirstFailures[rule.ID]; fixed && rule.Collected && !rule.SwitchedOff && rule.graceDays > 0 &&
		(recorded.IsZero() || recorded.After(now)) &&
		witness != nil && observations[0].Valid && !observations[0].Value && !witness.ObservedAt.After(now) && now.Sub(witness.ObservedAt) <= factMaxAge {
		fixedSince, err := fixedOSFailureSince(rule.fixedOSPolicies, *witness, now)
		if err != nil {
			return err
		}
		if !fixedSince.IsZero() && (first.IsZero() || fixedSince.Before(first)) {
			first = fixedSince
		}
	}
	if !first.IsZero() {
		observations[0].failureSince = first
	}
	subject.Observations = append(subject.Observations, observations...)
	return nil
}

// evaluate gathers each device's typed facts and live exceptions in the
// caller's snapshot and evaluates them at its database time, under limits and
// with the Owner's rule switches applied.
func (service *Service) evaluate(ctx context.Context, tx pgx.Tx, now time.Time, rows []deviceRow, switches switchSet, limits Limits) ([]Device, error) {
	ids := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.enrolment)
	}
	inventory := map[uuid.UUID][]InventoryFact{}
	facts, err := tx.Query(ctx, `SELECT fact.enrolment_id, fact.path, fact.value, fact.observed_at FROM mdm_inventory_facts fact
 WHERE fact.enrolment_id = ANY($1::uuid[]) AND fact.path = ANY($2::text[])
 AND EXISTS(SELECT 1 FROM mdm_enrolment_queue queue
  JOIN mdm_commands command ON command.id = queue.command_id AND command.request_type = fact.request_type
  JOIN mdm_command_results result ON result.queue_id = queue.id AND result.enrolment_id = queue.enrolment_id AND result.command_id = queue.command_id
  WHERE queue.enrolment_id = fact.enrolment_id AND queue.command_id = fact.command_id AND queue.state = 'acknowledged' AND result.status = 'Acknowledged')`, ids, securityInfoPaths)
	if err != nil {
		return nil, err
	}
	for facts.Next() {
		var enrolment uuid.UUID
		var fact InventoryFact
		var raw []byte
		if err := facts.Scan(&enrolment, &fact.Path, &raw, &fact.ObservedAt); err != nil {
			facts.Close()
			return nil, err
		}
		fact.Value = json.RawMessage(raw)
		inventory[enrolment] = append(inventory[enrolment], fact)
	}
	facts.Close()
	if err := facts.Err(); err != nil {
		return nil, err
	}
	exceptions, err := readLiveExceptions(ctx, tx, rows, now)
	if err != nil {
		return nil, err
	}
	inputsByID, err := readEvaluationInputs(ctx, tx, rows, switches)
	if err != nil {
		return nil, err
	}
	platformOf := map[uuid.UUID]string{}
	for _, row := range rows {
		platformOf[row.enrolment] = row.platform
	}
	assigned, err := readCheckPolicyAssignments(ctx, tx, ids, platformOf)
	if err != nil {
		return nil, err
	}
	catalog, err := readInventoryCheckCatalog(ctx, tx)
	if err != nil {
		return nil, err
	}
	scoped := make(map[uuid.UUID]Policy, len(rows))
	for _, row := range rows {
		if policy, ok := PolicyFor(row.platform); ok {
			scoped[row.enrolment] = scopedInventoryPolicy(switches.apply(policy), assigned[row.enrolment], catalog)
		}
	}
	subjects := map[uuid.UUID]groups.ComplianceInventorySubject{}
	for _, row := range rows {
		subject := catalog.subject(assigned[row.enrolment], row.enrolment, uuid.UUID(row.agent.Bytes))
		if len(subject.Predicates) != 0 {
			subjects[row.enrolment] = subject
		}
	}
	custom, err := groups.ReadComplianceInventory(ctx, tx, subjects, now, limits.FactMaxAge)
	if err != nil {
		return nil, err
	}
	applications, err := readRestrictedApps(ctx, tx, scoped, now, limits)
	if err != nil {
		return nil, err
	}
	starts, err := readGraceStarts(ctx, tx, ids, nil)
	if err != nil {
		return nil, err
	}
	softwareFacts, bounds, err := service.readInstalledSoftware(ctx, tx, rows, now)
	if err != nil {
		return nil, err
	}
	devices := make([]Device, 0, len(rows))
	var currency, macCurrency *osCurrency
	for _, row := range rows {
		policy, ok := scoped[row.enrolment]
		if !ok {
			continue
		}
		lastSeen := row.lastSeen
		subject := Subject{LastSeenAt: &lastSeen, Exceptions: exceptions[row.enrolment], FirstFailures: starts[row.enrolment]}
		inputs := inputsByID[row.enrolment]
		// A device input that could not be read makes only the rules resting
		// on it evaluation errors; every other rule, and every other device,
		// is still evaluated, so a proven failure still decides the verdict.
		subject.EvaluationErrors = failedRules(policy, inputs)
		ddm := statusfacts.Unreported()
		if inputs.ddm != nil {
			ddm = *inputs.ddm
		}
		if policy.Platform == IOSPolicy.Platform {
			subject.Observations = IOSObservations(ddm, inventory[row.enrolment], now, limits)
			if observation, present := applications[row.enrolment]; present {
				subject.Observations = append(subject.Observations, observation)
			}
			subject.NotApplicable = inputs.inapplicable
		} else {
			subject.Observations = MacOSObservations(inventory[row.enrolment], ddm)
			softwareFacts[row.enrolment].observe(policy, now, bounds, &subject)
		}
		if index := slices.IndexFunc(policy.Rules, func(rule Rule) bool { return rule.ID == osCurrentRule }); index >= 0 {
			rule := &policy.Rules[index]
			if rule.usesOSCatalogue() && policy.Platform == IOSPolicy.Platform && currency == nil {
				read, err := service.readIOSCurrency(ctx, tx, now)
				if err != nil {
					return nil, err
				}
				currency = &read
			}
			if rule.usesOSCatalogue() && policy.Platform == MacOSPolicy.Platform && inputs.ddm != nil && macCurrency == nil {
				read, err := service.readMacOSCurrency(ctx, tx, now)
				if err != nil {
					return nil, err
				}
				macCurrency = &read
			}
			ref, hardware := currency, row.productType
			if policy.Platform == MacOSPolicy.Platform {
				ref, hardware = macCurrency, MacOSHardware(ddm)
			}
			if err := ref.observe(rule, hardware, row.osWitness, &subject, now, limits.FactMaxAge); err != nil {
				return nil, err
			}
		}
		observeInventoryChecks(&subject, custom[row.enrolment])
		device := Device{EnrolmentID: row.enrolment.String(), Platform: row.platform, ModelFamily: row.modelFamily, OSVersion: row.osVersion, Verdict: Evaluate(policy, subject, now, limits)}
		if witness := row.osWitness; witness != nil && !witness.ObservedAt.After(now) && now.Sub(witness.ObservedAt) <= limits.FactMaxAge {
			device.AuthenticatedOSVersion = &witness.Version
		}
		if row.agent.Valid {
			id := uuid.UUID(row.agent.Bytes).String()
			device.DeviceID = &id
		}
		devices = append(devices, device)
	}
	return devices, nil
}

// readLiveExceptions returns the device and cohort exceptions in force at now
// for each listed enrolment, under its own platform's policy.
func readLiveExceptions(ctx context.Context, tx pgx.Tx, rows []deviceRow, now time.Time) (map[uuid.UUID][]Exception, error) {
	ids := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.enrolment)
	}
	exceptions := map[uuid.UUID][]Exception{}
	live, err := tx.Query(ctx, `SELECT id, enrolment_id, policy_id, rule_id, granted_at, expires_at FROM posture_exceptions
 WHERE enrolment_id = ANY($1::uuid[]) AND revoked_at IS NULL AND granted_at <= $2 AND expires_at > $2`, ids, now)
	if err != nil {
		return nil, err
	}
	policyOf := map[uuid.UUID]string{}
	for _, row := range rows {
		policy, _ := PolicyFor(row.platform)
		policyOf[row.enrolment] = policy.ID
	}
	for live.Next() {
		var id, enrolment uuid.UUID
		var policyID string
		var exception Exception
		if err := live.Scan(&id, &enrolment, &policyID, &exception.RuleID, &exception.GrantedAt, &exception.ExpiresAt); err != nil {
			live.Close()
			return nil, err
		}
		// An exception granted under another platform's policy never applies.
		if policyOf[enrolment] != policyID {
			continue
		}
		exception.ID, exception.Scope = id.String(), ScopeDevice
		exceptions[enrolment] = append(exceptions[enrolment], exception)
	}
	live.Close()
	if err := live.Err(); err != nil {
		return nil, err
	}
	cohorts, err := readCohortExceptions(ctx, tx, ids, policyOf, now)
	if err != nil {
		return nil, err
	}
	for enrolment, granted := range cohorts {
		exceptions[enrolment] = append(exceptions[enrolment], granted...)
	}
	return exceptions, nil
}

// ddmFacts are the facts each platform reads from the projected declarative
// status document (MacOSObservations and IOSObservations).
var ddmFacts = map[string][]string{
	MacOSPolicy.Platform: {FactFileVault, FactOSCurrent},
	IOSPolicy.Platform:   {FactPasscodePresent, FactPasscodeCompliant},
}

// failedRules lists the rules whose inputs could not be read: a rule whose
// fact comes (even in part) from an unreadable declarative status document,
// and every schema-gated rule when the gate could not be read.
func failedRules(policy Policy, inputs deviceInputs) []string {
	var failed []string
	for _, rule := range policy.Rules {
		needsDDM := slices.Contains(ddmFacts[policy.Platform], rule.Fact) && (rule.ID != osCurrentRule || rule.usesOSCatalogue())
		if (inputs.ddm == nil && needsDDM) || (inputs.gateFailed && rule.Gate != nil) {
			failed = append(failed, rule.ID)
		}
	}
	return failed
}

// deviceInputs is what could be read of one device's own inputs. A nil
// document means the declarative status projection could not be read; a
// gateFailed device's schema gate could not be read.
type deviceInputs struct {
	ddm          *statusfacts.DeviceFacts
	inapplicable []string
	gateFailed   bool
}

// readEvaluationInputs batches the normal read path within this evaluation's
// snapshot. Go decoding failures remain per-device. A SQL data exception or
// corruption still needs the existing savepoint-isolated reads to identify the
// affected device; systemic errors fail the whole read without retrying.
func readEvaluationInputs(ctx context.Context, tx pgx.Tx, rows []deviceRow, switches switchSet) (map[uuid.UUID]deviceInputs, error) {
	ids := make([]uuid.UUID, 0, len(rows))
	gatedIDs := make([]uuid.UUID, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.enrolment)
		policy, _ := PolicyFor(row.platform)
		if policy.Platform == IOSPolicy.Platform {
			for _, rule := range policy.Rules {
				if rule.Gate != nil {
					gatedIDs = append(gatedIDs, row.enrolment)
					break
				}
			}
		}
	}
	var documents map[uuid.UUID]statusfacts.ProjectionResult
	failed, err := perDevice(ctx, tx, func(savepoint pgx.Tx) error {
		var readErr error
		documents, readErr = statusfacts.ReadEnrolments(ctx, savepoint, ids)
		return readErr
	})
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]deviceInputs, len(rows))
	if failed {
		for _, row := range rows {
			policy, _ := PolicyFor(row.platform)
			inputs, err := readDeviceInputs(ctx, tx, switches.apply(policy), row.enrolment)
			if err != nil {
				return nil, err
			}
			result[row.enrolment] = inputs
		}
		return result, nil
	}
	for id, document := range documents {
		inputs := deviceInputs{}
		if document.Err == nil {
			ddm := document.DeviceFacts
			inputs.ddm = &ddm
		}
		result[id] = inputs
	}
	if len(gatedIDs) == 0 {
		return result, nil
	}
	// Apply the batch inside a savepoint as well, preserving the old recovery
	// semantics for a device-local SQL failure in the persisted target view.
	failed, err = perDevice(ctx, tx, func(savepoint pgx.Tx) error {
		targets, err := validationtarget.ReadMany(ctx, savepoint, gatedIDs)
		if err != nil {
			return err
		}
		for _, row := range rows {
			target, ok := targets[row.enrolment]
			if !ok {
				continue
			}
			policy, _ := PolicyFor(row.platform)
			inputs := result[row.enrolment]
			inputs.inapplicable = NotApplicableRules(switches.apply(policy), target)
			result[row.enrolment] = inputs
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if failed {
		for _, row := range rows {
			policy, _ := PolicyFor(row.platform)
			if policy.Platform != IOSPolicy.Platform {
				continue
			}
			inputs := result[row.enrolment]
			inputs.gateFailed, err = perDevice(ctx, tx, func(savepoint pgx.Tx) error {
				var readErr error
				inputs.inapplicable, readErr = notApplicable(ctx, savepoint, switches.apply(policy), row.enrolment)
				return readErr
			})
			if err != nil {
				return nil, err
			}
			result[row.enrolment] = inputs
		}
	}
	return result, nil
}

// readDeviceInputs reads one device's own inputs, its projected declarative
// status and (for iOS) its schema-gated rules, each inside its own savepoint.
// Only a failure that belongs to this device's stored data is that device's
// evaluation error: a document that does not decode or prove its provenance,
// or a database data exception (SQLSTATE class 22) or data corruption (XX001,
// XX002). Any other database error, a cancelled or expired context, or a
// failure to manage the savepoint fails the whole read, as before.
func readDeviceInputs(ctx context.Context, tx pgx.Tx, policy Policy, enrolment uuid.UUID) (deviceInputs, error) {
	var inputs deviceInputs
	var ddm statusfacts.DeviceFacts
	failed, err := perDevice(ctx, tx, func(savepoint pgx.Tx) error {
		var readErr error
		ddm, readErr = statusfacts.ReadEnrolment(ctx, savepoint, enrolment)
		return readErr
	})
	if err != nil {
		return deviceInputs{}, err
	}
	if !failed {
		inputs.ddm = &ddm
	}
	if policy.Platform == IOSPolicy.Platform {
		inputs.gateFailed, err = perDevice(ctx, tx, func(savepoint pgx.Tx) error {
			var readErr error
			inputs.inapplicable, readErr = notApplicable(ctx, savepoint, policy, enrolment)
			return readErr
		})
		if err != nil {
			return deviceInputs{}, err
		}
	}
	return inputs, nil
}

// perDevice runs one read in a savepoint. It reports failed for a failure that
// is the device's own (see readDeviceInputs) and returns any other as an error.
func perDevice(ctx context.Context, tx pgx.Tx, read func(pgx.Tx) error) (bool, error) {
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		return false, err
	}
	readErr := read(savepoint)
	if readErr == nil {
		return false, savepoint.Commit(ctx)
	}
	if rollbackErr := savepoint.Rollback(ctx); rollbackErr != nil {
		return false, rollbackErr
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if !deviceOwnFailure(readErr) {
		return false, readErr
	}
	return true, nil
}

// deviceOwnFailure reports whether a read failure belongs to one device's
// stored data rather than to the database or the read as a whole.
func deviceOwnFailure(err error) bool {
	var database *pgconn.PgError
	if errors.As(err, &database) {
		return strings.HasPrefix(database.Code, "22") || database.Code == "XX001" || database.Code == "XX002"
	}
	var connection *pgconn.ConnectError
	if errors.As(err, &connection) || pgconn.Timeout(err) || pgconn.SafeToRetry(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, pgx.ErrTxClosed) {
		return false
	}
	// What remains is the Go-side decoding of the device's own stored
	// document: an undecodable projection or one that fails its provenance.
	return true
}

// readCohortExceptions returns the cohort exceptions live at now that apply to
// each listed enrolment under its own policy. An exception applies only while
// the group's current revision is still the one pinned at grant and the group
// is still static, and only to an enrolment that is a member of that revision:
// directly, or through its device channel's verified correlation to an active
// agent endpoint member, where that agent is correlated (verified or high) to
// no other channel. A high-confidence correlation is a heuristic and proves
// nothing here. Anything less proves no membership, so the exception does not
// apply and the rule is evaluated as usual.
func readCohortExceptions(ctx context.Context, tx pgx.Tx, ids []uuid.UUID, policyOf map[uuid.UUID]string, now time.Time) (map[uuid.UUID][]Exception, error) {
	result := map[uuid.UUID][]Exception{}
	if len(ids) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, cohortMembersSQL+`
SELECT member.enrolment_id, live.id, live.group_id, live.policy_id, live.rule_id, live.granted_at, live.expires_at
FROM live JOIN member ON member.exception_id = live.id`, ids, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var enrolment, id, group uuid.UUID
		var policyID string
		exception := Exception{Scope: ScopeCohort}
		if err := rows.Scan(&enrolment, &id, &group, &policyID, &exception.RuleID, &exception.GrantedAt, &exception.ExpiresAt); err != nil {
			return nil, err
		}
		// A cohort exception granted under another platform's policy never
		// applies to this device.
		if policyOf[enrolment] != policyID {
			continue
		}
		exception.ID, exception.GroupID = id.String(), group.String()
		result[enrolment] = append(result[enrolment], exception)
	}
	return result, rows.Err()
}

// cohortMembersSQL yields live (the effective cohort exceptions at $2) and
// member (each listed enrolment of $1 covered by one of them).
const cohortMembersSQL = `WITH live AS (
  SELECT exception.id, exception.group_id, exception.group_revision, exception.policy_id, exception.rule_id, exception.granted_at, exception.expires_at
  FROM posture_cohort_exceptions exception
  JOIN device_groups grp ON grp.id = exception.live_group_id AND grp.current_revision = exception.group_revision
  WHERE exception.revoked_at IS NULL AND exception.granted_at <= $2 AND exception.expires_at > $2
  AND NOT EXISTS (SELECT 1 FROM device_group_rules rule WHERE rule.group_id = exception.group_id)
), ` + cohortMembershipSQL

const cohortMembershipSQL = `member AS (
  SELECT membership.enrolment_id, live.id AS exception_id
  FROM live
  JOIN device_group_enrolment_memberships membership ON membership.group_id = live.group_id AND membership.revision = live.group_revision
  WHERE ($1::uuid[] IS NULL OR membership.enrolment_id = ANY($1::uuid[]))
  UNION
  SELECT enrolment.id, live.id
  FROM live
  JOIN device_group_memberships membership ON membership.group_id = live.group_id AND membership.revision = live.group_revision
  JOIN managed_endpoints endpoint ON endpoint.id = membership.endpoint_id AND endpoint.status = 'active'
  JOIN mdm_agent_device_correlations correlation ON correlation.agent_device_id = endpoint.id AND correlation.status = 'verified'
  JOIN mdm_enrolments enrolment ON enrolment.device_channel_id = correlation.device_channel_id
  WHERE ($1::uuid[] IS NULL OR enrolment.id = ANY($1::uuid[]))
  AND (SELECT count(*) FROM mdm_agent_device_correlations other WHERE other.agent_device_id = endpoint.id AND other.status IN ('verified', 'high')) = 1
)`

// notApplicable reads the enrolment's persisted validation target and returns
// the rules Apple's schema refuses for its User Enrollment limits. A device
// whose target row is absent keeps every rule applicable.
func notApplicable(ctx context.Context, tx pgx.Tx, policy Policy, enrolment uuid.UUID) ([]string, error) {
	gated := false
	for _, rule := range policy.Rules {
		gated = gated || rule.Gate != nil
	}
	if !gated {
		return nil, nil
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return NotApplicableRules(policy, target), nil
}

// FleetQuery asks for one page of the fleet read. An empty Cursor is the first
// page; a zero Limit is the largest page, the limits file's fleetDevices.
type FleetQuery struct {
	Cursor    string
	Limit     uint64
	Selection *FleetSelection
}

// FleetSelection matches either identity. Only the verified link used for
// returning a device ID can match an agent endpoint.
type FleetSelection struct {
	Devices    []uuid.UUID
	Enrolments []uuid.UUID
}

// FleetPage lists one page of the device enrolments that have a policy, by
// enrolment id. The first page evaluates all of them in one snapshot, a bounded
// chunk at a time, to count them; a later page evaluates only its own devices.
func (service *Service) FleetPage(ctx context.Context, session auth.Session, query FleetQuery) (FleetView, error) {
	limit := query.Limit
	if limit == 0 {
		limit = service.limits.FleetDevices
	}
	if selection := query.Selection; selection != nil {
		if n := len(selection.Devices) + len(selection.Enrolments); n == 0 || uint64(n) > service.limits.FleetDevices {
			return FleetView{}, ErrInvalidInput
		}
	}
	if limit > service.limits.FleetDevices {
		return FleetView{}, ErrInvalidInput
	}
	var after *uuid.UUID
	if query.Cursor != "" {
		cursor, err := canonicalUUID(query.Cursor)
		if err != nil {
			return FleetView{}, ErrInvalidInput
		}
		after = &cursor
	}
	view := FleetView{Devices: []Device{}}
	err := service.read(ctx, session, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
		switches, err := readSwitches(ctx, tx)
		if err != nil {
			return err
		}
		catalog, err := readInventoryCheckCatalog(ctx, tx)
		if err != nil {
			return err
		}
		view.Policies = switches.policies()
		for i, policy := range view.Policies {
			view.Policies[i] = catalog.addRules(policy)
		}
		if view.IOSUpdateDelay, err = service.readIOSUpdateDelay(ctx, tx); err != nil {
			return err
		}
		if view.MacOSUpdateDelay, err = service.readMacOSUpdateDelay(ctx, tx); err != nil {
			return err
		}
		if view.Limits, err = readLimits(ctx, tx); err != nil {
			return err
		}
		view.AsOf = now.UTC()
		more := false
		if after == nil {
			view.Counts = &Counts{}
			err = service.visitMatchingEnrolments(ctx, tx, now, switches, view.Limits, query.Selection, func(device Device) error {
				view.Counts.add(device.Verdict.State)
				if more = uint64(len(view.Devices)) == limit; !more {
					view.Devices = append(view.Devices, device)
				}
				return nil
			})
		} else {
			var next *uuid.UUID
			view.Devices, next, err = service.evaluateEnrolments(ctx, tx, now, switches, view.Limits, query.Selection, after, limit)
			more = next != nil
		}
		if err != nil {
			return err
		}
		if err := nameDevices(ctx, tx, view.Devices); err != nil {
			return err
		}
		var endpointIDs []uuid.UUID
		for _, dev := range view.Devices {
			if dev.DeviceID != nil {
				endpointIDs = append(endpointIDs, uuid.MustParse(*dev.DeviceID))
			}
		}
		remediationStatuses, err := readFleetRemediationStatuses(ctx, tx, endpointIDs, now)
		if err != nil {
			return err
		}
		for i := range view.Devices {
			if view.Devices[i].DeviceID != nil {
				view.Devices[i].RemediationStatus = remediationStatuses[uuid.MustParse(*view.Devices[i].DeviceID)]
			}
		}
		view = view.page(more)
		view.CohortExceptions, err = readCohortHistory(ctx, tx, now, service.limits.ExceptionHistory)
		if err != nil {
			return err
		}
		if after == nil && query.Selection == nil {
			view.DailyHistory = fleettrends.ReadOptional(ctx, tx, "posture")
		}
		return nil
	})
	return view, err
}

// VisitFleet evaluates every device enrolment that has a policy in one
// snapshot, by enrolment id, and returns the time it was evaluated at.
func (service *Service) VisitFleet(ctx context.Context, session auth.Session, visit func(Device) error) (time.Time, error) {
	var asOf time.Time
	err := service.read(ctx, session, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
		switches, err := readSwitches(ctx, tx)
		if err != nil {
			return err
		}
		limits, err := readLimits(ctx, tx)
		if err != nil {
			return err
		}
		asOf = now.UTC()
		return service.visitEnrolments(ctx, tx, now, switches, limits, visit)
	})
	return asOf, err
}

// visitEnrolments evaluates every eligible enrolment in the caller's snapshot,
// by enrolment id, holding at most fleetDevices of them at a time.
func (service *Service) visitEnrolments(ctx context.Context, tx pgx.Tx, now time.Time, switches switchSet, limits Limits, visit func(Device) error) error {
	return service.visitMatchingEnrolments(ctx, tx, now, switches, limits, nil, visit)
}

func (service *Service) visitEnrolmentsForScope(ctx context.Context, tx pgx.Tx, now time.Time, switches switchSet, limits Limits, scope *accessScope, visit func(Device) error) error {
	if scope == nil {
		return service.visitMatchingEnrolments(ctx, tx, now, switches, limits, nil, visit)
	}
	if _, err := tx.Exec(ctx, `DECLARE posture_enrolments NO SCROLL CURSOR FOR `+accessScopeCTE("$2", "$3")+deviceColumns+enrolmentScopeFilter("enrolment.id", "enrolment.device_channel_id")+` ORDER BY enrolment.id`,
		policyPlatforms(), scope.userID, scope.qualified); err != nil {
		return err
	}
	fetch := `FETCH FORWARD ` + strconv.FormatUint(service.limits.FleetDevices, 10) + ` FROM posture_enrolments`
	for {
		rows, err := tx.Query(ctx, fetch)
		if err != nil {
			return err
		}
		page, err := scanDevices(rows)
		if err != nil {
			return err
		}
		if len(page) > 0 {
			devices, err := service.evaluate(ctx, tx, now, page, switches, limits)
			if err != nil {
				return err
			}
			for _, device := range devices {
				if err := visit(device); err != nil {
					return err
				}
			}
		}
		if uint64(len(page)) < service.limits.FleetDevices {
			_, err = tx.Exec(ctx, `CLOSE posture_enrolments`)
			return err
		}
	}
}

func (service *Service) visitMatchingEnrolments(ctx context.Context, tx pgx.Tx, now time.Time, switches switchSet, limits Limits, selection *FleetSelection, visit func(Device) error) error {
	// A full visit needs every enrolment. Keep one ordered scan open so the
	// joins for contact, OS and agent evidence run once across all batches.
	var err error
	if selection == nil {
		_, err = tx.Exec(ctx, `DECLARE posture_enrolments NO SCROLL CURSOR FOR `+deviceColumns+` ORDER BY enrolment.id`, policyPlatforms())
	} else {
		_, err = tx.Exec(ctx, `DECLARE posture_enrolments NO SCROLL CURSOR FOR `+selectedDeviceColumns, policyPlatforms(), selection.Enrolments, selection.Devices, nil)
	}
	if err != nil {
		return err
	}
	fetch := `FETCH FORWARD ` + strconv.FormatUint(service.limits.FleetDevices, 10) + ` FROM posture_enrolments`
	for {
		rows, err := tx.Query(ctx, fetch)
		if err != nil {
			return err
		}
		page, err := scanDevices(rows)
		if err != nil {
			return err
		}
		if len(page) > 0 {
			devices, err := service.evaluate(ctx, tx, now, page, switches, limits)
			if err != nil {
				return err
			}
			for _, device := range devices {
				if err := visit(device); err != nil {
					return err
				}
			}
		}
		if uint64(len(page)) < service.limits.FleetDevices {
			_, err = tx.Exec(ctx, `CLOSE posture_enrolments`)
			return err
		}
	}
}

// evaluateEnrolments evaluates the next limit eligible enrolments after the
// given one. It returns the last one's id while more follow, otherwise nil.
func (service *Service) evaluateEnrolments(ctx context.Context, tx pgx.Tx, now time.Time, switches switchSet, limits Limits, selection *FleetSelection, after *uuid.UUID, limit uint64) ([]Device, *uuid.UUID, error) {
	size := int64(limit) + 1 // #nosec G115 -- limit is at most fleetDevices, which the limits file bounds below MaxInt32.
	var rows pgx.Rows
	var err error
	if selection == nil {
		rows, err = tx.Query(ctx, deviceColumns+` AND ($2::uuid IS NULL OR enrolment.id > $2) ORDER BY enrolment.id LIMIT $3`, policyPlatforms(), after, size)
	} else {
		rows, err = tx.Query(ctx, selectedDeviceColumns+` LIMIT $5`, policyPlatforms(), selection.Enrolments, selection.Devices, after, size)
	}
	if err != nil {
		return nil, nil, err
	}
	page, err := scanDevices(rows)
	if err != nil {
		return nil, nil, err
	}
	if len(page) == 0 {
		return []Device{}, nil, nil
	}
	var next *uuid.UUID
	if uint64(len(page)) > limit {
		page = page[:limit]
		next = &page[limit-1].enrolment
	}
	devices, err := service.evaluate(ctx, tx, now, page, switches, limits)
	return devices, next, err
}

// nameDevices adds each listed enrolment's display names.
func nameDevices(ctx context.Context, tx pgx.Tx, devices []Device) error {
	ids := make([]string, 0, len(devices))
	for _, device := range devices {
		ids = append(ids, device.EnrolmentID)
	}
	display, err := inventory.ReadEnrolmentDisplay(ctx, tx, ids)
	if err != nil {
		return err
	}
	for i := range devices {
		if identity, ok := display[devices[i].EnrolmentID]; ok {
			devices[i].DeviceNames = &identity.DeviceNames
		}
	}
	return nil
}

// Device evaluates one enrolment or active agent endpoint and lists any MDM
// exception history. A correlated endpoint resolves to its enrolment verdict.
func (service *Service) Device(ctx context.Context, session auth.Session, deviceID string) (DeviceView, error) {
	id, err := canonicalUUID(deviceID)
	if err != nil {
		return DeviceView{}, ErrInvalidInput
	}
	var view DeviceView
	err = service.read(ctx, session, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
		// Look up the direct enrolment and any linked channels by key before
		// evaluating the correlation. Only the verified, unambiguous agent_id
		// from deviceColumns can match an indirect lookup.
		rows, err := tx.Query(ctx, `SELECT * FROM (`+deviceColumns+`
			AND enrolment.id IN (
				SELECT $2::uuid
				UNION ALL
				SELECT candidate.id FROM mdm_agent_device_correlations link
				JOIN mdm_enrolments candidate USING (device_channel_id)
				WHERE link.agent_device_id = $2
			)
			) evaluated
			WHERE enrolment_id = $2 OR agent_id = $2
			ORDER BY (enrolment_id = $2) DESC LIMIT 1`, policyPlatforms(), id)
		if err != nil {
			return err
		}
		devices, err := scanDevices(rows)
		if err != nil {
			return err
		}
		switches, err := readSwitches(ctx, tx)
		if err != nil {
			return err
		}
		limits, err := readLimits(ctx, tx)
		if err != nil {
			return err
		}
		catalog, err := readInventoryCheckCatalog(ctx, tx)
		if err != nil {
			return err
		}
		if len(devices) == 0 {
			agents, err := readAgentOnlyDevices(ctx, tx, &id, nil, 1)
			if err != nil {
				return err
			}
			if len(agents) != 1 {
				return ErrNotFound
			}
			evaluated, err := service.evaluateAgentDevices(ctx, tx, now, agents, switches, limits)
			if err != nil {
				return err
			}
			table := IndexCheckPolicies(evaluated, true)
			view = DeviceView{AsOf: now.UTC(), Device: evaluated[0], Policy: catalog.addRules(switches.apply(MacOSPolicy)), Exceptions: []ExceptionRecord{}, CheckPolicies: table, Limits: limits}
			if view.Device.DeviceID != nil {
				view.Remediations, err = readDeviceRemediationEpisodes(ctx, tx, uuid.MustParse(*view.Device.DeviceID), now)
				if err != nil {
					return err
				}
			}
			view.CommandLineTools, err = readCommandLineTools(ctx, tx, view.Device, now, limits.FactMaxAge)
			return err
		}
		evaluated, err := service.evaluate(ctx, tx, now, devices, switches, limits)
		if err != nil {
			return err
		}
		if len(evaluated) != 1 {
			return ErrNotFound
		}
		policy, _ := PolicyFor(devices[0].platform)
		policy = catalog.addRules(switches.apply(policy))
		history, err := readExceptions(ctx, tx, devices[0].enrolment, policy.ID, now, service.limits.ExceptionHistory)
		if err != nil {
			return err
		}
		table := IndexCheckPolicies(evaluated, true)
		view = DeviceView{AsOf: now.UTC(), Device: evaluated[0], Policy: policy, Exceptions: history, CheckPolicies: table, Limits: limits}
		if view.Device.DeviceID != nil {
			view.Remediations, err = readDeviceRemediationEpisodes(ctx, tx, uuid.MustParse(*view.Device.DeviceID), now)
			if err != nil {
				return err
			}
		}
		if devices[0].enrolment == id {
			_, _, evidence, err := statusfacts.InvalidDeclarationRepresentative(ctx, tx, &id)
			if err != nil {
				return err
			}
			view.InvalidDeclaration = evidence
		}
		view.CommandLineTools, err = readCommandLineTools(ctx, tx, view.Device, now, limits.FactMaxAge)
		return err
	})
	return view, err
}

func readExceptions(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, policyID string, now time.Time, maximum uint64) ([]ExceptionRecord, error) {
	rows, err := tx.Query(ctx, `SELECT id, policy_id, rule_id, granted_by, granted_at, expires_at, revoked_by, revoked_at FROM posture_exceptions
 WHERE enrolment_id = $1 AND policy_id = $2 ORDER BY granted_at DESC, id LIMIT $3`, enrolment, policyID, int64(maximum)) // #nosec G115 -- the limits file bounds exceptionHistory below MaxInt32.
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []ExceptionRecord{}
	for rows.Next() {
		var id, grantedBy uuid.UUID
		var revokedBy pgtype.UUID
		var record ExceptionRecord
		if err := rows.Scan(&id, &record.PolicyID, &record.RuleID, &grantedBy, &record.GrantedAt, &record.ExpiresAt, &revokedBy, &record.RevokedAt); err != nil {
			return nil, err
		}
		record.ID, record.GrantedBy = id.String(), grantedBy.String()
		record.GrantedAt, record.ExpiresAt = record.GrantedAt.UTC(), record.ExpiresAt.UTC()
		if revokedBy.Valid {
			by := uuid.UUID(revokedBy.Bytes).String()
			record.RevokedBy = &by
		}
		switch {
		case record.RevokedAt != nil:
			at := record.RevokedAt.UTC()
			record.RevokedAt, record.State = &at, "revoked"
		case !record.ExpiresAt.After(now):
			record.State = "expired"
		default:
			record.State = "active"
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func readCohortHistory(ctx context.Context, tx pgx.Tx, now time.Time, maximum uint64) ([]CohortExceptionRecord, error) {
	rows, err := tx.Query(ctx, `SELECT exception.id, exception.group_id, exception.group_name_snapshot, exception.group_revision,
 grp.id IS NULL OR grp.current_revision <> exception.group_revision OR EXISTS (SELECT 1 FROM device_group_rules rule WHERE rule.group_id = exception.group_id),
 exception.policy_id, exception.rule_id, exception.granted_by, exception.granted_at, exception.expires_at, exception.revoked_by, exception.revoked_at
 FROM posture_cohort_exceptions exception LEFT JOIN device_groups grp ON grp.id = exception.live_group_id
 ORDER BY exception.granted_at DESC, exception.id LIMIT $1`, int64(maximum)) // #nosec G115 -- the limits file bounds exceptionHistory below MaxInt32.
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []CohortExceptionRecord{}
	for rows.Next() {
		var id, group, grantedBy uuid.UUID
		var revokedBy pgtype.UUID
		var record CohortExceptionRecord
		if err := rows.Scan(&id, &group, &record.GroupName, &record.GroupRevision, &record.GroupChanged, &record.PolicyID, &record.RuleID, &grantedBy, &record.GrantedAt, &record.ExpiresAt, &revokedBy, &record.RevokedAt); err != nil {
			return nil, err
		}
		record.ID, record.GroupID, record.GrantedBy = id.String(), group.String(), grantedBy.String()
		record.GrantedAt, record.ExpiresAt = record.GrantedAt.UTC(), record.ExpiresAt.UTC()
		if revokedBy.Valid {
			by := uuid.UUID(revokedBy.Bytes).String()
			record.RevokedBy = &by
		}
		record.State = exceptionState(record.RevokedAt, record.ExpiresAt, now)
		if record.RevokedAt != nil {
			at := record.RevokedAt.UTC()
			record.RevokedAt = &at
		}
		result = append(result, record)
	}
	return result, rows.Err()
}

func exceptionState(revokedAt *time.Time, expiresAt, now time.Time) string {
	switch {
	case revokedAt != nil:
		return "revoked"
	case !expiresAt.After(now):
		return "expired"
	default:
		return "active"
	}
}

// GrantCohort sets one rule of one policy aside for every member of one static
// device group's current revision, which the grant pins. It needs a fresh
// native Owner session holding identity.manage and is audited in the same
// transaction. A dynamic group, or one with no revision, is refused
// (ErrCohortGroupNotStatic). A rule that already has a live exception for the
// group's current revision under the policy is a conflict: an exception is
// replaced by revoking it first. A live exception pinned to an earlier revision
// no longer applies, so it does not block a re-grant. Nothing is sent to any
// device.
func (service *Service) GrantCohort(ctx context.Context, session auth.Session, request CohortGrantRequest) (CohortExceptionRecord, error) {
	group, err := canonicalUUID(request.GroupID)
	if err != nil || request.GroupRevision < 1 || !ruleIdentifier.MatchString(request.PolicyID) || !ruleIdentifier.MatchString(request.RuleID) || request.ExpiresAt.IsZero() || !request.ExpiresAt.Equal(request.ExpiresAt.Truncate(time.Second)) {
		return CohortExceptionRecord{}, ErrInvalidInput
	}
	policy, ok := policyByID(request.PolicyID)
	if !ok {
		return CohortExceptionRecord{}, ErrInvalidInput
	}
	var record CohortExceptionRecord
	err = service.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		known, err := inventoryRuleKnown(ctx, tx, policy, request.RuleID)
		if err != nil {
			return err
		}
		if !known {
			return ErrInvalidInput
		}
		if !request.ExpiresAt.After(now) || request.ExpiresAt.Sub(now) > service.limits.ExceptionMaximum {
			return ErrInvalidInput
		}
		// The group row lock serialises grants on one group and holds its
		// current revision until the grant commits.
		var name string
		var revision int64
		var dynamic bool
		err = tx.QueryRow(ctx, `SELECT name, current_revision, EXISTS (SELECT 1 FROM device_group_rules rule WHERE rule.group_id = grp.id) FROM device_groups grp WHERE id = $1 FOR NO KEY UPDATE`, group).Scan(&name, &revision, &dynamic)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if dynamic || revision < 1 {
			return ErrCohortGroupNotStatic
		}
		if request.GroupRevision != revision {
			return ErrConflict
		}
		var live bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM posture_cohort_exceptions WHERE group_id = $1 AND group_revision = $5 AND policy_id = $2 AND rule_id = $3 AND revoked_at IS NULL AND expires_at > $4)`, group, policy.ID, request.RuleID, now, revision).Scan(&live); err != nil {
			return err
		}
		if live {
			return ErrConflict
		}
		id := uuid.New()
		expires := request.ExpiresAt.UTC()
		if _, err := tx.Exec(ctx, `INSERT INTO posture_cohort_exceptions (id, group_id, group_revision, policy_id, rule_id, granted_by, granted_at, expires_at) VALUES ($1, $2, $8, $3, $4, $5, $6, $7)`, id, group, policy.ID, request.RuleID, actor, now, expires, revision); err != nil {
			return err
		}
		entry, err := audit.NewPostureCohortExceptionGrantedEvent(actor.String(), group.String(), id.String(), policy.ID, request.RuleID, expires)
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		record = CohortExceptionRecord{ID: id.String(), GroupID: group.String(), GroupName: name, GroupRevision: revision, PolicyID: policy.ID, RuleID: request.RuleID, GrantedBy: actor.String(), GrantedAt: now.UTC(), ExpiresAt: expires, State: "active"}
		return nil
	})
	return record, err
}

// RevokeCohort ends a live cohort exception early. An expired or already
// revoked exception is a conflict; revocation is one-way.
func (service *Service) RevokeCohort(ctx context.Context, session auth.Session, exceptionID string) (CohortExceptionRecord, error) {
	exception, err := canonicalUUID(exceptionID)
	if err != nil {
		return CohortExceptionRecord{}, ErrInvalidInput
	}
	var record CohortExceptionRecord
	err = service.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		var group, grantedBy uuid.UUID
		err := tx.QueryRow(ctx, `SELECT exception.group_id, exception.group_name_snapshot, exception.group_revision,
 grp.id IS NULL OR grp.current_revision <> exception.group_revision OR EXISTS (SELECT 1 FROM device_group_rules rule WHERE rule.group_id = exception.group_id),
 exception.policy_id, exception.rule_id, exception.granted_by, exception.granted_at, exception.expires_at, exception.revoked_at
 FROM posture_cohort_exceptions exception LEFT JOIN device_groups grp ON grp.id = exception.live_group_id WHERE exception.id = $1 FOR UPDATE OF exception`, exception).
			Scan(&group, &record.GroupName, &record.GroupRevision, &record.GroupChanged, &record.PolicyID, &record.RuleID, &grantedBy, &record.GrantedAt, &record.ExpiresAt, &record.RevokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if record.RevokedAt != nil || !record.ExpiresAt.After(now) {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE posture_cohort_exceptions SET revoked_by = $2, revoked_at = $3 WHERE id = $1 AND revoked_at IS NULL`, exception, actor, now); err != nil {
			return err
		}
		entry, err := audit.NewPostureCohortExceptionRevokedEvent(actor.String(), group.String(), exception.String(), record.PolicyID, record.RuleID)
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		by, at := actor.String(), now.UTC()
		record.ID, record.GroupID, record.GrantedBy, record.RevokedBy, record.RevokedAt, record.State = exception.String(), group.String(), grantedBy.String(), &by, &at, "revoked"
		record.GrantedAt, record.ExpiresAt = record.GrantedAt.UTC(), record.ExpiresAt.UTC()
		return nil
	})
	return record, err
}

// Grant sets one rule aside on one device. A rule with a live exception
// already is a conflict: an exception is replaced by revoking it first.
func (service *Service) Grant(ctx context.Context, session auth.Session, request GrantRequest) (ExceptionRecord, error) {
	enrolment, err := canonicalUUID(request.EnrolmentID)
	if err != nil || !ruleIdentifier.MatchString(request.RuleID) || request.ExpiresAt.IsZero() || !request.ExpiresAt.Equal(request.ExpiresAt.Truncate(time.Second)) {
		return ExceptionRecord{}, ErrInvalidInput
	}
	var record ExceptionRecord
	err = service.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		platform, err := lockDevice(ctx, tx, enrolment)
		if err != nil {
			return err
		}
		policy, ok := PolicyFor(platform)
		if !ok {
			return ErrInvalidInput
		}
		known, err := inventoryRuleAssigned(ctx, tx, policy, enrolment, request.RuleID)
		if err != nil {
			return err
		}
		if !known {
			return ErrInvalidInput
		}
		if !request.ExpiresAt.After(now) || request.ExpiresAt.Sub(now) > service.limits.ExceptionMaximum {
			return ErrInvalidInput
		}
		inapplicable, err := notApplicable(ctx, tx, policy, enrolment)
		if err != nil {
			return err
		}
		if slices.Contains(inapplicable, request.RuleID) {
			return ErrRuleNotApplicable
		}
		var live bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM posture_exceptions WHERE enrolment_id = $1 AND policy_id = $2 AND rule_id = $3 AND revoked_at IS NULL AND expires_at > $4)`, enrolment, policy.ID, request.RuleID, now).Scan(&live); err != nil {
			return err
		}
		if live {
			return ErrConflict
		}
		id := uuid.New()
		expires := request.ExpiresAt.UTC()
		if _, err := tx.Exec(ctx, `INSERT INTO posture_exceptions (id, enrolment_id, policy_id, rule_id, granted_by, granted_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`, id, enrolment, policy.ID, request.RuleID, actor, now, expires); err != nil {
			return err
		}
		entry, err := audit.NewPostureExceptionGrantedEvent(actor.String(), enrolment.String(), id.String(), policy.ID, request.RuleID, expires)
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		record = ExceptionRecord{ID: id.String(), PolicyID: policy.ID, RuleID: request.RuleID, GrantedBy: actor.String(), GrantedAt: now.UTC(), ExpiresAt: expires, State: "active"}
		return nil
	})
	return record, err
}

// Revoke ends a live exception early. An expired or already revoked exception
// is a conflict; revocation is one-way.
func (service *Service) Revoke(ctx context.Context, session auth.Session, enrolmentID, exceptionID string) (ExceptionRecord, error) {
	enrolment, enrolmentErr := canonicalUUID(enrolmentID)
	exception, exceptionErr := canonicalUUID(exceptionID)
	if enrolmentErr != nil || exceptionErr != nil {
		return ExceptionRecord{}, ErrInvalidInput
	}
	var record ExceptionRecord
	err := service.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		if _, err := lockDevice(ctx, tx, enrolment); err != nil {
			return err
		}
		var grantedBy uuid.UUID
		err := tx.QueryRow(ctx, `SELECT policy_id, rule_id, granted_by, granted_at, expires_at, revoked_at FROM posture_exceptions WHERE id = $1 AND enrolment_id = $2 FOR UPDATE`, exception, enrolment).
			Scan(&record.PolicyID, &record.RuleID, &grantedBy, &record.GrantedAt, &record.ExpiresAt, &record.RevokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if record.RevokedAt != nil || !record.ExpiresAt.After(now) {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE posture_exceptions SET revoked_by = $2, revoked_at = $3 WHERE id = $1 AND revoked_at IS NULL`, exception, actor, now); err != nil {
			return err
		}
		entry, err := audit.NewPostureExceptionRevokedEvent(actor.String(), enrolment.String(), exception.String(), record.PolicyID, record.RuleID)
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		by, at := actor.String(), now.UTC()
		record.ID, record.GrantedBy, record.RevokedBy, record.RevokedAt, record.State = exception.String(), grantedBy.String(), &by, &at, "revoked"
		record.GrantedAt, record.ExpiresAt = record.GrantedAt.UTC(), record.ExpiresAt.UTC()
		return nil
	})
	return record, err
}

// SetRuleSwitch switches one rule of one policy off (switchedOff true) or back
// on, for every device the policy covers. A rule with no recorded position has
// its shipped one, which is on unless the rule is DefaultOff. It requires a fresh native Owner
// session holding identity.manage and is audited in the same transaction with
// only the policy and rule. Switching a rule to the position it already holds
// is a conflict, so a retry never records a second change. Nothing is sent to
// any device.
func (service *Service) SetRuleSwitch(ctx context.Context, session auth.Session, policyID, ruleID string, switchedOff bool) (RuleSwitch, error) {
	if !ruleIdentifier.MatchString(policyID) || !ruleIdentifier.MatchString(ruleID) {
		return RuleSwitch{}, ErrInvalidInput
	}
	policy, ok := policyByID(policyID)
	if !ok || !policy.RuleKnown(ruleID) {
		return RuleSwitch{}, ErrNotFound
	}
	var result RuleSwitch
	err := service.write(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		var tag pgconn.CommandTag
		var err error
		if switchedOff == policy.shipsOff(ruleID) {
			// A rule with no row already has its shipped position, so moving
			// back to it changes only a row that records the other one.
			tag, err = tx.Exec(ctx, `UPDATE posture_rule_switches SET switched_off = $3, changed_by = $4, changed_at = $5 WHERE policy_id = $1 AND rule_id = $2 AND switched_off <> $3`, policy.ID, ruleID, switchedOff, actor, now)
		} else {
			tag, err = tx.Exec(ctx, `INSERT INTO posture_rule_switches (policy_id, rule_id, switched_off, changed_by, changed_at) VALUES ($1, $2, $3, $4, $5)
 ON CONFLICT (policy_id, rule_id) DO UPDATE SET switched_off = EXCLUDED.switched_off, changed_by = EXCLUDED.changed_by, changed_at = EXCLUDED.changed_at
 WHERE posture_rule_switches.switched_off <> EXCLUDED.switched_off`, policy.ID, ruleID, switchedOff, actor, now)
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		entry, err := audit.NewPostureRuleSwitchEvent(actor.String(), policy.ID, ruleID, switchedOff)
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		result = RuleSwitch{PolicyID: policy.ID, RuleID: ruleID, SwitchedOff: switchedOff, ChangedBy: actor.String(), ChangedAt: now.UTC()}
		return nil
	})
	return result, err
}

// SetIOSUpdateDelay sets the iOS and iPadOS update delay in whole days, 0
// through the limits file's maximum. It needs a fresh fleet-wide session
// holding operations.create and is audited in the same transaction with the
// actor alone: the audit fact carries no delay value. Setting the value the
// setting already holds is a conflict, so a retry never records a second
// change. Nothing is sent to any device.
func (service *Service) SetIOSUpdateDelay(ctx context.Context, session auth.Session, delayDays int) (IOSUpdateDelaySetting, error) {
	if delayDays < 0 || uint64(delayDays) > service.limits.IOSUpdateDelayMaximumDays {
		return IOSUpdateDelaySetting{}, ErrInvalidInput
	}
	var result IOSUpdateDelaySetting
	err := service.writeUpdateDelay(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		tag, err := tx.Exec(ctx, `UPDATE posture_ios_update_settings SET delay_days = $1, changed_by = $2, changed_at = $3 WHERE singleton AND delay_days IS DISTINCT FROM $1`, int32(delayDays), actor, now) // #nosec G115 -- the limits file bounds the delay below MaxInt32.
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		entry, err := audit.NewPostureIOSUpdateDelaySetEvent(actor.String())
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		result, err = service.readIOSUpdateDelay(ctx, tx)
		return err
	})
	return result, err
}

// SetMacOSUpdateDelay sets the macOS update delay in whole days, 0 through the
// limits file's maximum, under the same custody as SetIOSUpdateDelay: a fresh
// fleet-wide session holding operations.create, one value-free audit fact in
// the same transaction, and a conflict for the value already held. Nothing is
// sent to any device.
func (service *Service) SetMacOSUpdateDelay(ctx context.Context, session auth.Session, delayDays int) (UpdateDelaySetting, error) {
	if delayDays < 0 || uint64(delayDays) > service.limits.MacOSUpdateDelayMaximumDays {
		return UpdateDelaySetting{}, ErrInvalidInput
	}
	var result UpdateDelaySetting
	err := service.writeUpdateDelay(ctx, session, func(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
		tag, err := tx.Exec(ctx, `UPDATE posture_macos_update_settings SET delay_days = $1, changed_by = $2, changed_at = $3 WHERE singleton AND delay_days IS DISTINCT FROM $1`, int32(delayDays), actor, now) // #nosec G115 -- the limits file bounds the delay below MaxInt32.
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		entry, err := audit.NewPostureMacOSUpdateDelaySetEvent(actor.String())
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		result, err = service.readMacOSUpdateDelay(ctx, tx)
		return err
	})
	return result, err
}

// Sweep is the server's posture pass: it evaluates every device enrolment
// that has a policy, a bounded page per transaction, and records each verdict
// with the time and the authentication generation it was evaluated for.
// A direct persisted non-compliant-to-compliant change records recovery.
// A verdict that changes to non-compliant from the last decisive verdict
// (compliant or non-compliant; stale and unknown reads are not decisive)
// appends one value-free posture.device.non-compliant audit fact in the same
// transaction as the new state, so a device that keeps failing through a stale
// or unknown read is not notified again; the fact which the existing audit-to-notification bridge delivers to the
// subscribed sinks. The verdict row is locked first, so a transition is
// recorded once however many sweeps run; a device's first recorded verdict is
// a baseline and notifies nothing. After verdict pages, it records applicable
// post-activation exception grant expiries with durable receipts, also in
// bounded transactions. It returns the number of notification facts recorded.
// Actionable grace can queue a display-only notice; nothing here contacts a
// device or executes an action on it.
func (service *Service) Sweep(ctx context.Context) (int, error) {
	return service.sweep(ctx, store.DatabaseNow)
}

// Insert the page's first verdicts together. Only an insert that won the
// conflict can notify for an expired grace period.
type sweepVerdicts struct {
	enrolments       []uuid.UUID
	policies, states []string
	decisive         []*string
}

func (v sweepVerdicts) insert(ctx context.Context, tx pgx.Tx, now time.Time) (map[uuid.UUID]bool, error) {
	if len(v.enrolments) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `INSERT INTO posture_verdict_states (enrolment_id, policy_id, state, decisive_state, changed_at)
		SELECT enrolment_id, policy_id, state, decisive_state, $5
		FROM unnest($1::uuid[], $2::text[], $3::text[], $4::text[]) AS initial(enrolment_id, policy_id, state, decisive_state)
		ON CONFLICT (enrolment_id) DO NOTHING RETURNING enrolment_id`, v.enrolments, v.policies, v.states, v.decisive, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	inserted := make(map[uuid.UUID]bool, len(v.enrolments))
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		inserted[id] = true
	}
	return inserted, rows.Err()
}

func lastDecisiveState(state State, previous *string) *string {
	if state == StateCompliant || state == StateNonCompliant {
		value := string(state)
		return &value
	}
	return previous
}

func (service *Service) sweep(ctx context.Context, clock func(context.Context, pgx.Tx) (time.Time, error)) (int, error) {
	page := int64(service.limits.FleetDevices) // #nosec G115 -- the limits file bounds fleetDevices below MaxInt32.
	after, notified := uuid.Nil, 0
	for {
		var last uuid.UUID
		var listed int64
		var pageTransitions int
		err := service.run(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(ctx context.Context, tx pgx.Tx) error {
			now, err := clock(ctx, tx)
			if err != nil {
				return err
			}
			rows, err := tx.Query(ctx, deviceColumns+` AND enrolment.id > $2 ORDER BY enrolment.id LIMIT $3`, policyPlatforms(), after, page)
			if err != nil {
				return err
			}
			devices, err := scanDevices(rows)
			if err != nil || len(devices) == 0 {
				return err
			}
			listed, last = int64(len(devices)), devices[len(devices)-1].enrolment
			ids := make([]uuid.UUID, 0, len(devices))
			for _, device := range devices {
				ids = append(ids, device.enrolment)
			}
			type recorded struct {
				state    State
				policy   string
				decisive *string
			}
			prior := map[uuid.UUID]recorded{}
			locked, err := tx.Query(ctx, `SELECT enrolment_id, policy_id, state, decisive_state FROM posture_verdict_states WHERE enrolment_id = ANY($1::uuid[]) FOR UPDATE`, ids)
			if err != nil {
				return err
			}
			for locked.Next() {
				var enrolment uuid.UUID
				var state, policy string
				var decisive *string
				if err := locked.Scan(&enrolment, &policy, &state, &decisive); err != nil {
					locked.Close()
					return err
				}
				prior[enrolment] = recorded{state: State(state), policy: policy, decisive: decisive}
			}
			locked.Close()
			if err := locked.Err(); err != nil {
				return err
			}
			switches, err := readSwitches(ctx, tx)
			if err != nil {
				return err
			}
			limits, err := readLimits(ctx, tx)
			if err != nil {
				return err
			}
			evaluated, err := service.evaluate(ctx, tx, now, devices, switches, limits)
			if err != nil {
				return err
			}
			// Each rule's result is recorded beside the verdict (#1570), so a
			// device group can target a rule from the same evaluation.
			var ruleEnrolments, evaluatedEnrolments []uuid.UUID
			var initial, changed sweepVerdicts
			var events []audit.Entry
			var ruleIDs, ruleStates []string
			for _, device := range evaluated {
				enrolment := uuid.MustParse(device.EnrolmentID)
				evaluatedEnrolments = append(evaluatedEnrolments, enrolment)
				for _, rule := range device.Verdict.Rules {
					// Unsupported is a coverage label, not a result a device group
					// can match. Leaving it out also removes any previous Unknown row.
					if rule.State == RuleUnsupported {
						continue
					}
					ruleEnrolments, ruleIDs, ruleStates = append(ruleEnrolments, enrolment), append(ruleIDs, rule.RuleID), append(ruleStates, string(rule.State))
				}
				if _, seen := prior[enrolment]; !seen {
					initial.enrolments = append(initial.enrolments, enrolment)
					initial.policies = append(initial.policies, device.Verdict.PolicyID)
					initial.states = append(initial.states, string(device.Verdict.State))
					initial.decisive = append(initial.decisive, lastDecisiveState(device.Verdict.State, nil))
				}
			}
			inserted, err := initial.insert(ctx, tx, now)
			if err != nil {
				return err
			}
			for i, device := range evaluated {
				enrolment := evaluatedEnrolments[i]
				state := device.Verdict.State
				previous, seen := prior[enrolment]
				if !seen {
					// Keep the zero-day baseline silent. An already expired
					// configured grace is actionable even on the first sweep.
					if !inserted[enrolment] || !hasExpiredGrace(device.Verdict) {
						continue
					}
				} else {
					if previous.state == state {
						continue
					}
					decisive := lastDecisiveState(state, previous.decisive)
					changed.enrolments = append(changed.enrolments, enrolment)
					changed.policies = append(changed.policies, device.Verdict.PolicyID)
					changed.states = append(changed.states, string(state))
					changed.decisive = append(changed.decisive, decisive)
				}
				var entry audit.Entry
				var err error
				switch {
				case state == StateCompliant && previous.state == StateNonCompliant && previous.policy == device.Verdict.PolicyID:
					entry, err = audit.NewPostureDeviceRecoveredEvent(audit.Server(), device.EnrolmentID, device.Verdict.PolicyID)
				case state == StateNonCompliant && (previous.decisive == nil || *previous.decisive != string(StateNonCompliant)):
					entry, err = audit.NewPostureDeviceNonCompliantEvent(audit.Server(), device.EnrolmentID, device.Verdict.PolicyID)
				default:
					continue
				}
				if err != nil {
					return err
				}
				events = append(events, entry)
			}
			if len(changed.enrolments) > 0 {
				// These are precisely the existing rows locked above. Keep the first-seen
				// conflict and grace handling separate.
				if _, err := tx.Exec(ctx, `UPDATE posture_verdict_states AS verdict
 SET policy_id=v.policy_id,state=v.state,decisive_state=v.decisive_state,changed_at=$5
 FROM unnest($1::uuid[],$2::text[],$3::text[],$4::text[]) AS v(enrolment_id,policy_id,state,decisive_state)
 WHERE verdict.enrolment_id=v.enrolment_id`, changed.enrolments, changed.policies, changed.states, changed.decisive, now); err != nil {
					return err
				}
			}
			if err := audit.NewPostgresAppender().AppendSet(ctx, tx, events); err != nil {
				return err
			}
			transitions := len(events)
			if err := recordGraceStarts(ctx, tx, now, evaluated, false); err != nil {
				return err
			}
			if err := recordRuleResults(ctx, tx, now, evaluatedEnrolments, ruleEnrolments, ruleIDs, ruleStates); err != nil {
				return err
			}
			// Every evaluated verdict is renewed, changed or not, with the
			// authentication generation this snapshot evaluated, so a reader can
			// tell it from one a failing sweep or an earlier enrolment left.
			if _, err := tx.Exec(ctx, `UPDATE posture_verdict_states AS verdict
				SET evaluated_at = $2, authentication_generation = device.authentication_generation
				FROM mdm_enrolments AS enrolment JOIN mdm_devices AS device ON device.device_channel_id = enrolment.device_channel_id
				WHERE verdict.enrolment_id = enrolment.id AND enrolment.id = ANY($1::uuid[])`, evaluatedEnrolments, now); err != nil {
				return err
			}
			pageTransitions = transitions
			return nil
		})
		if err != nil {
			return notified, err
		}
		notified += pageTransitions
		if listed < page {
			if err := service.sweepAgentGrace(ctx, page, clock); err != nil {
				return notified, err
			}
			if err := service.sweepScriptRemediation(ctx, clock); err != nil {
				return notified, err
			}
			expired, err := service.sweepExpiredExceptions(ctx)
			return notified + expired, err
		}
		after = last
	}
}

// recordRuleResults replaces the evaluated devices' recorded rule results
// with this sweep's group-rule facts: an omitted result is removed, and a
// result's changed_at moves only when its state changes.
func recordRuleResults(ctx context.Context, tx pgx.Tx, now time.Time, evaluated, enrolments []uuid.UUID, rules, states []string) error {
	if len(evaluated) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `DELETE FROM posture_rule_result_states AS result
		WHERE result.enrolment_id = ANY($1::uuid[])
		AND NOT EXISTS (SELECT 1 FROM unnest($2::uuid[], $3::text[]) AS current(enrolment_id, rule_id)
			WHERE current.enrolment_id = result.enrolment_id AND current.rule_id = result.rule_id)`, evaluated, enrolments, rules); err != nil {
		return err
	}
	if len(enrolments) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO posture_rule_result_states (enrolment_id, rule_id, state, changed_at)
		SELECT current.enrolment_id, current.rule_id, current.state, $4
		FROM unnest($1::uuid[], $2::text[], $3::text[]) AS current(enrolment_id, rule_id, state)
		ON CONFLICT (enrolment_id, rule_id) DO UPDATE SET state = EXCLUDED.state, changed_at = EXCLUDED.changed_at
		WHERE posture_rule_result_states.state IS DISTINCT FROM EXCLUDED.state`, enrolments, rules, states, now)
	return err
}

// lockDevice locks the enrolment row so grants and revocations on one device
// serialise, and returns the device's platform. Only an evaluated device (an
// enabled, checked-in device-channel enrolment with a policy) takes exceptions.
func lockDevice(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (string, error) {
	var platform *string
	err := tx.QueryRow(ctx, `SELECT device.platform FROM mdm_enrolments enrolment
 JOIN mdm_devices device ON device.device_channel_id = enrolment.device_channel_id
 WHERE enrolment.id = $1 AND enrolment.user_channel_id IS NULL AND enrolment.enabled AND NOT enrolment.checked_out
 FOR NO KEY UPDATE OF enrolment`, enrolment).Scan(&platform)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if platform == nil {
		return "", ErrNotFound
	}
	if _, ok := PolicyFor(*platform); !ok {
		return "", ErrNotFound
	}
	return *platform, nil
}

var ruleIdentifier = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, ErrInvalidInput)
}
