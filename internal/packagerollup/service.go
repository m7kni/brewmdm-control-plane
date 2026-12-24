// Package packagerollup provides the package-first, inventory-authorized
// read model. It deliberately exposes only facts observed in inventory.
package packagerollup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrForbidden    = errors.New("package rollup authority is unavailable")
	ErrInvalidInput = errors.New("package rollup input is invalid")
	ErrNotFound     = errors.New("package rollup resource is unavailable")
	ErrUnavailable  = errors.New("package rollup service is unavailable")
)

type Service struct {
	pool      *pgxpool.Pool
	pageItems uint64
}

func NewService(pool *pgxpool.Pool, pageItems uint64) *Service {
	return &Service{pool: pool, pageItems: pageItems}
}

type Package struct {
	Kind             string       `json:"kind"`
	Identity         string       `json:"identity"`
	DevicesInstalled uint64       `json:"devicesInstalled"`
	OutdatedDevices  uint64       `json:"outdatedDevices"`
	Installation     Installation `json:"installation"`
	AsOf             time.Time    `json:"asOf"`
	// DependencyCount is the number of distinct declared direct dependencies
	// observed for this formula across current endpoint edge heads. Installed
	// dependency edges remain stored separately and never drive this count.
	DependencyCount uint64 `json:"dependencyCount"`
	// DependentCount is the number of distinct current declared dependers. The
	// depender need not itself be installed; dependency observations are facts
	// about formula metadata, not assertions about installed package rows.
	DependentCount uint64 `json:"dependentCount"`
	// VersionSummary is set only when the list was asked for it. It stays nil
	// for a package whose device facts cannot be summarised.
	VersionSummary *VersionSummary `json:"versionSummary,omitempty"`
}
type Page struct {
	Items     []Package `json:"items"`
	Truncated bool      `json:"truncated"`
}
type Device struct {
	DeviceID          string       `json:"deviceId"`
	DeviceName        string       `json:"deviceName"`
	InstalledVersions []string     `json:"installedVersions"`
	Installation      Installation `json:"installation"`
	Outdated          bool         `json:"outdated"`
	CurrentVersion    *string      `json:"currentVersion"`
	AsOf              time.Time    `json:"asOf"`
}

// Installation identifies whether Homebrew reports a package as explicitly
// requested or present only as a dependency. A formula is explicit when any
// currently installed version has installedOnRequest true; this preserves the
// fact that Homebrew reports the bit per version, not per formula.
type Installation string

const dependencyEdgeFamily = "declared"

const (
	InstallationExplicit   Installation = "explicit"
	InstallationTransitive Installation = "transitive"
)

type Detail struct {
	Kind      string   `json:"kind"`
	Identity  string   `json:"identity"`
	Devices   []Device `json:"devices"`
	Truncated bool     `json:"truncated"`
}

// License is a verbatim formula licence rollup. A nil value means Homebrew
// did not state a licence; it is intentionally a distinct row, never a zero.
type License struct {
	License  *string `json:"license"`
	Devices  uint64  `json:"devices"`
	Formulae uint64  `json:"formulae"`
}
type LicensePage struct {
	Items []License `json:"items"`
}

func (service *Service) Licenses(ctx context.Context, session auth.Session) (LicensePage, error) {
	result := LicensePage{}
	err := service.authorized(ctx, session, func(tx pgx.Tx) error {
		// Group the two keys independently so PostgreSQL can deduplicate
		// rows in parallel. UNION ALL keeps both contributions
		// to the unknown licence without having to join on a nullable key.
		rows, err := tx.Query(ctx, `SELECT license, count(device_id), count(token)
			FROM (
				SELECT license, device_id, NULL::text AS token
				FROM device_homebrew_inventory_current_packages
				WHERE kind = 'formula'
				GROUP BY license, device_id
				UNION ALL
				SELECT license, NULL::uuid, token
				FROM device_homebrew_inventory_current_packages
				WHERE kind = 'formula'
				GROUP BY license, tap_key, token
			) AS distinct_keys
			GROUP BY license
			ORDER BY license IS NULL DESC, license ASC`)
		if err != nil {
			return fmt.Errorf("list licence rollups: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item License
			var devices, formulae int64
			if err := rows.Scan(&item.License, &devices, &formulae); err != nil {
				return err
			}
			if devices <= 0 || formulae <= 0 || (item.License != nil && (!validText(*item.License) || *item.License == "")) {
				return ErrUnavailable
			}
			item.Devices, item.Formulae = uint64(devices), uint64(formulae)
			result.Items = append(result.Items, item)
		}
		return rows.Err()
	})
	if err != nil {
		return LicensePage{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []License{}
	}
	return result, nil
}

func (service *Service) List(ctx context.Context, session auth.Session, kind, search, license string, unknownLicense, outdatedOnly, hideDependencies bool) (Page, error) {
	return service.list(ctx, session, kind, search, license, unknownLicense, outdatedOnly, hideDependencies, false)
}

// ListWithVersionSummaries is List with each package's version summary, read in
// the same transaction.
func (service *Service) ListWithVersionSummaries(ctx context.Context, session auth.Session, kind, search, license string, unknownLicense, outdatedOnly, hideDependencies bool) (Page, error) {
	return service.list(ctx, session, kind, search, license, unknownLicense, outdatedOnly, hideDependencies, true)
}

func (service *Service) list(ctx context.Context, session auth.Session, kind, search, license string, unknownLicense, outdatedOnly, hideDependencies, summarize bool) (Page, error) {
	if kind != "formula" && kind != "cask" || !validText(search) || !validText(license) || (license != "" && unknownLicense) || (kind == "cask" && (license != "" || unknownLicense)) {
		return Page{}, ErrInvalidInput
	}
	result := Page{}
	err := service.authorized(ctx, session, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT rollup.kind, rollup.tap_key, rollup.token, rollup.devices_installed, rollup.outdated_devices, classification.installation, rollup.as_of,
			COALESCE((SELECT count(DISTINCT (edge.dependency_tap_key, edge.dependency_token)) FROM device_homebrew_dependency_edge_current edge WHERE edge.family = $8 AND edge.dependent_tap_key = rollup.tap_key AND edge.dependent_token = rollup.token), 0),
			COALESCE((SELECT count(DISTINCT (edge.dependent_tap_key, edge.dependent_token)) FROM device_homebrew_dependency_edge_current edge WHERE edge.family = $8 AND edge.dependency_tap_key = rollup.tap_key AND edge.dependency_token = rollup.token), 0)
			FROM homebrew_inventory_package_rollups AS rollup
			JOIN homebrew_inventory_package_installation_rollups AS classification
			  ON (classification.kind, classification.tap_key, classification.token) = (rollup.kind, rollup.tap_key, rollup.token)
			WHERE rollup.kind = $1
			  AND ($2::text = '' OR (CASE WHEN rollup.tap_key = '' THEN rollup.token ELSE rollup.tap_key || '/' || rollup.token END) ILIKE '%' || $2 || '%' ESCAPE E'\\')
			  AND (NOT $3::boolean OR rollup.outdated_devices > 0)
			  AND ($4::text = '' OR EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages AS licence_package WHERE licence_package.kind = rollup.kind AND licence_package.tap_key = rollup.tap_key AND licence_package.token = rollup.token AND licence_package.license = $4))
			  AND (NOT $5::boolean OR EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages AS unknown_licence_package WHERE unknown_licence_package.kind = rollup.kind AND unknown_licence_package.tap_key = rollup.tap_key AND unknown_licence_package.token = rollup.token AND unknown_licence_package.license IS NULL))
			  AND (NOT $6::boolean OR classification.installation = 'explicit')
			ORDER BY rollup.token ASC, rollup.tap_key ASC LIMIT $7`, kind, escape(search), outdatedOnly, license, unknownLicense, hideDependencies, int64(service.pageItems+1), dependencyEdgeFamily) // #nosec G115 -- NewService validation rejects pageItems at or above MaxInt64 before use.
		if err != nil {
			return fmt.Errorf("list package rollups: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var item Package
			var tap string
			var installed, outdated, dependencies, dependents int64
			if err := rows.Scan(&item.Kind, &tap, &item.Identity, &installed, &outdated, &item.Installation, &item.AsOf, &dependencies, &dependents); err != nil {
				return err
			}
			if !validPackage(item.Kind, tap, item.Identity) || installed <= 0 || outdated < 0 || outdated > installed || dependencies < 0 || dependents < 0 || !validInstallation(item.Installation) || item.AsOf.IsZero() {
				return ErrUnavailable
			}
			item.Identity = identity(tap, item.Identity)
			item.DevicesInstalled, item.OutdatedDevices, item.DependencyCount, item.DependentCount, item.AsOf = uint64(installed), uint64(outdated), uint64(dependencies), uint64(dependents), item.AsOf.UTC()
			result.Items = append(result.Items, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		result.Truncated = trimPackageOverflow(&result.Items, service.pageItems)
		if !summarize {
			return nil
		}
		return service.summarizeVersions(ctx, tx, kind, result.Items)
	})
	if err != nil {
		return Page{}, classify(err)
	}
	if result.Items == nil {
		result.Items = []Package{}
	}
	return result, nil
}

func (service *Service) Read(ctx context.Context, session auth.Session, kind, value string, outdatedOnly bool) (Detail, error) {
	tap, token, err := parseIdentity(kind, value)
	if err != nil {
		return Detail{}, ErrInvalidInput
	}
	result := Detail{Kind: kind, Identity: value}
	err = service.authorized(ctx, session, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT endpoint.id, endpoint.name, package.facts, observation.accepted_at
			FROM device_homebrew_inventory_current_packages AS package
			JOIN managed_endpoints AS endpoint ON endpoint.id = package.device_id
			JOIN homebrew_inventory_observations AS observation ON (observation.device_id, observation.observation_id) = (package.device_id, package.observation_id)
			WHERE package.kind = $1 AND package.tap_key = $2 AND package.token = $3
			  AND (NOT $4::boolean OR COALESCE((package.facts->>'outdated')::boolean, false))
			ORDER BY endpoint.name ASC, endpoint.id ASC LIMIT $5`, kind, tap, token, outdatedOnly, int64(service.pageItems+1)) // #nosec G115 -- NewService validation rejects pageItems at or above MaxInt64 before use.
		if err != nil {
			return fmt.Errorf("read package rollup: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id, name string
			var facts []byte
			var asOf time.Time
			if err := rows.Scan(&id, &name, &facts, &asOf); err != nil {
				return err
			}
			item, err := decodeDevice(kind, id, name, facts, asOf)
			if err != nil {
				return err
			}
			result.Devices = append(result.Devices, item)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(result.Devices) == 0 {
			return ErrNotFound
		}
		result.Truncated = trimDeviceOverflow(&result.Devices, service.pageItems)
		return nil
	})
	if err != nil {
		return Detail{}, classify(err)
	}
	return result, nil
}

func decodeDevice(kind, id, name string, facts []byte, asOf time.Time) (Device, error) {
	item := Device{DeviceID: id, DeviceName: name, AsOf: asOf.UTC()}
	if _, err := canonicalid.Read(id); err != nil || name == "" || asOf.IsZero() {
		return Device{}, ErrUnavailable
	}
	if err := decodeFacts(kind, facts, &item); err != nil {
		return Device{}, err
	}
	return item, nil
}

func trimPackageOverflow(items *[]Package, limit uint64) bool {
	if uint64(len(*items)) <= limit {
		return false
	}
	*items = (*items)[:len(*items)-1]
	return true
}

func trimDeviceOverflow(items *[]Device, limit uint64) bool {
	if uint64(len(*items)) <= limit {
		return false
	}
	*items = (*items)[:len(*items)-1]
	return true
}

func (service *Service) authorized(ctx context.Context, session auth.Session, operation func(pgx.Tx) error) error {
	if service == nil || service.pool == nil || service.pageItems == 0 || service.pageItems >= uint64(math.MaxInt64) || ctx == nil || operation == nil {
		return ErrForbidden
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrForbidden
		}
		err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead)
		if err != nil {
			return ErrForbidden
		}
		return operation(tx)
	})
}
func classify(err error) error {
	if errors.Is(err, ErrForbidden) || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrNotFound) {
		return err
	}
	return ErrUnavailable
}
func validText(value string) bool { return !strings.ContainsRune(value, '\x00') }

// escape makes a search literal under the list query's backslash ESCAPE clause.
func escape(value string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)
}
func identity(tap, token string) string {
	if tap == "" {
		return token
	}
	return tap + "/" + token
}
func parseIdentity(kind, value string) (string, string, error) {
	if kind != "formula" && kind != "cask" || value == "" || strings.ContainsRune(value, '\x00') {
		return "", "", ErrInvalidInput
	}
	index := strings.LastIndex(value, "/")
	if index < 0 {
		return "", value, nil
	}
	if index == 0 || index == len(value)-1 {
		return "", "", ErrInvalidInput
	}
	return value[:index], value[index+1:], nil
}
func validPackage(kind, tap, token string) bool {
	return (kind == "formula" || kind == "cask") && token != "" && !strings.ContainsRune(tap, '\x00') && !strings.ContainsRune(token, '\x00')
}
func decodeFacts(kind string, raw []byte, item *Device) error {
	var facts struct {
		Installed []struct {
			Version string `json:"version"`
		} `json:"installed"`
		InstalledVersion string  `json:"installedVersion"`
		Outdated         bool    `json:"outdated"`
		CurrentVersion   *string `json:"currentVersion"`
	}
	if json.Unmarshal(raw, &facts) != nil {
		return ErrUnavailable
	}
	item.Outdated, item.CurrentVersion = facts.Outdated, facts.CurrentVersion
	if kind == "formula" {
		installation, err := classifyFormulaInstallation(raw)
		if err != nil {
			return err
		}
		item.Installation = installation
		for _, installed := range facts.Installed {
			if installed.Version == "" {
				return ErrUnavailable
			}
			item.InstalledVersions = append(item.InstalledVersions, installed.Version)
		}
	} else if facts.InstalledVersion != "" {
		item.Installation = InstallationExplicit
		item.InstalledVersions = []string{facts.InstalledVersion}
	}
	if len(item.InstalledVersions) == 0 {
		return ErrUnavailable
	}
	return nil
}

func validInstallation(value Installation) bool {
	return value == InstallationExplicit || value == InstallationTransitive
}

func classifyFormulaInstallation(raw []byte) (Installation, error) {
	var facts struct {
		Installed []struct {
			InstalledOnRequest bool `json:"installedOnRequest"`
		} `json:"installed"`
	}
	if json.Unmarshal(raw, &facts) != nil || len(facts.Installed) == 0 {
		return "", ErrUnavailable
	}
	for _, installed := range facts.Installed {
		if installed.InstalledOnRequest {
			return InstallationExplicit, nil
		}
	}
	return InstallationTransitive, nil
}
