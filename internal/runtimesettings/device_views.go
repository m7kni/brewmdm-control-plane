package runtimesettings

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// DeviceView is a named display recipe. It carries no data or access grant.
type DeviceView struct {
	Name  string `json:"name"`
	Query string `json:"query"`
}

// PersonalDeviceView adds the owner's opt-in publication flag.
type PersonalDeviceView struct {
	DeviceView
	Shared bool `json:"shared"`
}

// DeviceViewPreferences returns private settings and a separate, read-only
// projection of published views, available to admins only.
type DeviceViewPreferences struct {
	Revision    int64                `json:"revision"`
	Columns     *string              `json:"columns"`
	Views       []PersonalDeviceView `json:"views"`
	SharedViews []DeviceView         `json:"sharedViews"`
	CanShare    bool                 `json:"canShare"`
}

// DeviceViewLimits holds the storage bounds for a single user's preferences.
type DeviceViewLimits struct {
	Views        int `json:"views"`
	NameBytes    int `json:"nameBytes"`
	QueryBytes   int `json:"queryBytes"`
	ColumnsBytes int `json:"columnsBytes"`
}

//go:embed device-view-limits.v1.json
var deviceViewLimitsJSON []byte

var deviceViewLimits = func() DeviceViewLimits {
	var limits DeviceViewLimits
	if err := json.Unmarshal(deviceViewLimitsJSON, &limits); err != nil || limits.Views <= 0 || limits.NameBytes <= 0 || limits.QueryBytes <= 0 || limits.ColumnsBytes <= 0 {
		panic("invalid device view limits")
	}
	return limits
}()

// DeviceViewLimitsV1 returns the bounds shared by validation and OpenAPI.
func DeviceViewLimitsV1() DeviceViewLimits { return deviceViewLimits }

var deviceViewColumns = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9]*(,[a-zA-Z][a-zA-Z0-9]*)*$`)

func validateDeviceViewPreferences(columns *string, views []PersonalDeviceView) bool {
	if columns != nil && (len(*columns) > deviceViewLimits.ColumnsBytes || !deviceViewColumns.MatchString(*columns)) {
		return false
	}
	if views == nil || len(views) > deviceViewLimits.Views {
		return false
	}
	names := make(map[string]bool, len(views))
	for _, view := range views {
		if view.Name == "" || len(view.Name) > deviceViewLimits.NameBytes || strings.TrimSpace(view.Name) != view.Name || strings.ContainsFunc(view.Name, unicode.IsControl) || names[view.Name] || len(view.Query) > deviceViewLimits.QueryBytes {
			return false
		}
		names[view.Name] = true
		parameters, err := url.ParseQuery(view.Query)
		if err != nil {
			return false
		}
		if parameters.Has("filter") && parameters.Get("view") != "triage" {
			return false
		}
		for key, values := range parameters {
			if len(values) != 1 || strings.ContainsFunc(values[0], unicode.IsControl) {
				return false
			}
			switch key {
			case "view":
				if values[0] != "triage" {
					return false
				}
			case "filter":
				switch values[0] {
				case "all", "attention", "stale", "never-seen", "mdm-only", "agent-and-mdm":
				default:
					return false
				}
			case "columns":
				if len(values[0]) > deviceViewLimits.ColumnsBytes || !deviceViewColumns.MatchString(values[0]) {
					return false
				}
			case "osVersion", "user", "tag":
				if values[0] == "" || !utf8.ValidString(values[0]) {
					return false
				}
			case "supervised":
				if values[0] != "true" && values[0] != "false" {
					return false
				}
			case "enrolmentType":
				if values[0] != "device" && values[0] != "user-enrollment-device" {
					return false
				}
			case "group":
				_, err := canonicalid.Read(values[0])
				if err != nil {
					return false
				}
			case "warrantyEndsWithinDays", "leaseEndsWithinDays":
				days, err := strconv.ParseUint(values[0], 10, 31)
				if err != nil || strconv.FormatUint(days, 10) != values[0] {
					return false
				}
			case "search", "platform", "management", "status", "liveness", "placement", "ring", "agentReleaseMismatch", "policyDeviation", "compliance", "retired", "license", "licenseUnknown", "vulnerabilityKind", "vulnerabilityIdentity", "vulnerabilityAdvisoryId", "sort", "direction", "groupId", "showHidden":
				// These are the Devices list's inputs. The list still interprets
				// them under the viewer's current permissions and data scope.
			default:
				return false
			}
		}
	}
	return true
}

func checkDeviceViewActor(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, capability authz.Capability, write bool) error {
	if actor.ReadGrant != nil {
		return auth.ErrSessionUnavailable
	}
	if actor.AgentGrant != nil {
		return auth.RequireAgentGrant(ctx, tx, actor, capability, write)
	}
	if !write {
		return auth.RequireActorCapabilityRead(ctx, tx, actor, now, capability)
	}
	user, session, ok := browserSession(actor)
	if !ok {
		return auth.ErrSessionUnavailable
	}
	return auth.RequireSessionCapability(ctx, tx, user, session, now, capability)
}

func deviceViewShareAuthority(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, write bool) (bool, error) {
	// This preset-only capability is held by Admin and Owner, but cannot
	// be granted to a custom role. Fleet read alone is only personal.
	var err error
	if actor.AgentGrant != nil {
		err = auth.RequireAgentGrant(ctx, tx, actor, authz.FleetRead, write, authz.GovernanceMutate)
	} else {
		err = checkDeviceViewActor(ctx, tx, actor, now, authz.GovernanceMutate, write)
	}
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return false, nil
	}
	return err == nil, err
}

// ReadDeviceViewPreferences rechecks the settings reader and scopes private
// settings to the authenticated user, not a caller-supplied identifier.
func (s *Store) ReadDeviceViewPreferences(ctx context.Context, actor auth.Session) (DeviceViewPreferences, error) {
	return s.deviceViewTransaction(ctx, actor, false, nil)
}

// SaveDeviceViewPreferences replaces the actor's settings only when the
// expected revision is still current. Revision 0 means no saved settings yet.
func (s *Store) SaveDeviceViewPreferences(ctx context.Context, actor auth.Session, expected int64, columns *string, views []PersonalDeviceView) (DeviceViewPreferences, error) {
	if expected < 0 || !validateDeviceViewPreferences(columns, views) {
		return DeviceViewPreferences{}, ErrInvalidValue
	}
	return s.deviceViewTransaction(ctx, actor, true, func(tx pgx.Tx, canShare bool) error {
		if !canShare && slices.ContainsFunc(views, func(view PersonalDeviceView) bool { return view.Shared }) {
			// Losing sharing authority must not stop an operator changing
			// unrelated preferences or withdrawing existing publications.
			if err := retainDeviceViewShares(ctx, tx, actor.UserID, expected, views); err != nil {
				return err
			}
		}
		encoded, err := json.Marshal(views)
		if err != nil {
			return err
		}
		var revision int64
		if expected == 0 {
			err = tx.QueryRow(ctx, `INSERT INTO device_view_preferences(user_id, revision, columns, views)
VALUES ($1, 1, $2, $3) ON CONFLICT (user_id) DO NOTHING RETURNING revision`, actor.UserID, columns, encoded).Scan(&revision)
		} else {
			err = tx.QueryRow(ctx, `UPDATE device_view_preferences SET columns=$2, views=$3, revision=revision+1
WHERE user_id=$1 AND revision=$4 RETURNING revision`, actor.UserID, columns, encoded, expected).Scan(&revision)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return err
		}
		return auth.RecordAgentResource(ctx, tx, actor.UserID)
	})
}

func retainDeviceViewShares(ctx context.Context, tx pgx.Tx, user string, expected int64, views []PersonalDeviceView) error {
	var previous []PersonalDeviceView
	err := tx.QueryRow(ctx, `SELECT views FROM device_view_preferences WHERE user_id=$1 AND revision=$2`, user, expected).Scan(&previous)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	for _, view := range views {
		if view.Shared && !slices.Contains(previous, view) {
			return ErrForbidden
		}
	}
	return nil
}

func (s *Store) deviceViewTransaction(ctx context.Context, actor auth.Session, write bool, mutate func(pgx.Tx, bool) error) (DeviceViewPreferences, error) {
	if s == nil || s.pool == nil {
		return DeviceViewPreferences{}, ErrUnavailable
	}
	result := DeviceViewPreferences{Views: []PersonalDeviceView{}, SharedViews: []DeviceView{}}
	options := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	if write {
		options = pgx.TxOptions{}
	}
	err := store.WithTx(ctx, s.pool, options, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := checkDeviceViewActor(ctx, tx, actor, now, authz.FleetRead, write); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return err
		}
		result.CanShare, err = deviceViewShareAuthority(ctx, tx, actor, now, write)
		if err != nil {
			return err
		}
		if mutate != nil {
			if err := mutate(tx, result.CanShare); err != nil {
				return err
			}
		}
		err = tx.QueryRow(ctx, `SELECT revision, columns, views FROM device_view_preferences WHERE user_id=$1`, actor.UserID).Scan(&result.Revision, &result.Columns, &result.Views)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !result.CanShare {
			return nil
		}
		// Select only the published display fields. Do not serialize the
		// other user's identity, column defaults or private saved views.
		rows, err := tx.Query(ctx, `SELECT DISTINCT item->>'name' AS name, item->>'query' AS query
FROM device_view_preferences AS p CROSS JOIN LATERAL jsonb_array_elements(p.views) AS v(item)
WHERE p.user_id <> $1 AND item->'shared' = 'true'::jsonb
ORDER BY name, query`, actor.UserID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var view DeviceView
			if err := rows.Scan(&view.Name, &view.Query); err != nil {
				return err
			}
			result.SharedViews = append(result.SharedViews, view)
		}
		return rows.Err()
	})
	switch {
	case err == nil:
		return result, nil
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrConflict):
		return DeviceViewPreferences{}, err
	default:
		return DeviceViewPreferences{}, ErrUnavailable
	}
}
