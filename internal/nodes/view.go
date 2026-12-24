package nodes

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// The closed list of warnings a registry view can carry. Local warnings
// describe the node answering this read.
const (
	WarningMixedRelease          = "mixed-release"
	WarningConfigurationDiffers  = "configuration-differs"
	WarningNoLeaseHolder         = "no-lease-holder"
	WarningSupersededWaiting     = "superseded-waiting"
	WarningSignInDiscovery       = "sign-in-discovery-unavailable"
	WarningStorageNotVerified    = "storage-not-verified"
	WarningPackageFull           = "package-store-full"
	WarningPackageUnwritable     = "package-store-unwritable"
	WarningDatabaseFull          = "database-disk-full"
	WarningClockStep             = "clock-step"
	WarningDevicePathUnavailable = "device-path-unavailable"
	WarningIssuerRenewalDue      = "issuer-renewal-due"
	WarningTLSUnobserved         = "tls-unobserved"
)

// Warnings is the closed list, in the order a view reports them.
func Warnings() []string {
	return []string{
		WarningMixedRelease, WarningConfigurationDiffers, WarningNoLeaseHolder, WarningSupersededWaiting,
		WarningSignInDiscovery, WarningStorageNotVerified, WarningPackageFull, WarningPackageUnwritable, WarningDatabaseFull,
		WarningClockStep, WarningDevicePathUnavailable, WarningIssuerRenewalDue, WarningTLSUnobserved,
	}
}

// maximumNodes bounds one view. A deployment runs a handful of nodes, and a
// row nothing refreshes is removed after a day.
const maximumNodes = 256

// NodeView is one node as the console shows it. The configuration fingerprint
// and the key versions are compared here and never returned.
type NodeView struct {
	NodeID                string    `json:"nodeId"`
	HostLabel             string    `json:"hostLabel"`
	ReleaseVersion        string    `json:"releaseVersion"`
	State                 string    `json:"state"`
	Live                  bool      `json:"live"`
	StartedAt             time.Time `json:"startedAt"`
	LastSeenAt            time.Time `json:"lastSeenAt"`
	SchemaCurrent         bool      `json:"schemaCurrent"`
	ConfigurationMatches  bool      `json:"configurationMatches"`
	HoldsMaintenanceLease bool      `json:"holdsMaintenanceLease"`
}

// LeaseView is the maintenance lease while a node holds it unexpired; both
// members are null when it is free.
type LeaseView struct {
	HolderNodeID *string    `json:"holderNodeId"`
	ExpiresAt    *time.Time `json:"expiresAt"`
}

// View is the registry as GET /api/v1/system/nodes returns it.
type View struct {
	RefusedDeviceCount    int        `json:"refusedDeviceCount,omitempty"`
	CommittedSchemaDigest string     `json:"committedSchemaDigest"`
	MaintenanceLease      LeaseView  `json:"maintenanceLease"`
	Nodes                 []NodeView `json:"nodes"`
	Warnings              []string   `json:"warnings"`
}

// LocalHealth holds observations on this node even when it cannot write
// to the database. A working store cannot clear another store's warning.
type LocalHealth struct {
	TLSUnobserved         atomic.Bool
	IssuerRenewalDue      atomic.Bool
	DevicePathUnavailable atomic.Bool
	ClockStep             atomic.Bool
	DatabaseFull          atomic.Bool
	Catalogue, Updates    packagebucket.WriteHealth
}

func (h *LocalHealth) appendWarnings(warnings []string) []string {
	if h == nil {
		return warnings
	}
	catalogue, updates := h.Catalogue.Fault(), h.Updates.Fault()
	if errors.Is(catalogue, packagebucket.ErrNoRoom) || errors.Is(updates, packagebucket.ErrNoRoom) {
		warnings = append(warnings, WarningPackageFull)
	}
	if errors.Is(catalogue, packagebucket.ErrNotWritable) || errors.Is(updates, packagebucket.ErrNotWritable) {
		warnings = append(warnings, WarningPackageUnwritable)
	}
	if h.DatabaseFull.Load() {
		warnings = append(warnings, WarningDatabaseFull)
	}
	if h.ClockStep.Load() {
		warnings = append(warnings, WarningClockStep)
	}
	if h.DevicePathUnavailable.Load() {
		warnings = append(warnings, WarningDevicePathUnavailable)
	}
	if h.IssuerRenewalDue.Load() {
		warnings = append(warnings, WarningIssuerRenewalDue)
	}
	if h.TLSUnobserved.Load() {
		warnings = append(warnings, WarningTLSUnobserved)
	}
	return warnings
}

// Reader reads the registry for a person or an agent credential holding
// governance.read.
type Reader struct {
	pool            *pgxpool.Pool
	signInFailed    func() bool
	storageVerified func() bool
	local           *LocalHealth
}

func NewReader(pool *pgxpool.Pool) *Reader { return &Reader{pool: pool} }

// WithLocalHealth includes failures observed by the serving process.
func (reader *Reader) WithLocalHealth(local *LocalHealth) *Reader {
	reader.local = local
	return reader
}

// WithSignInDiscovery reports the last completed check on this node.
func (reader *Reader) WithSignInDiscovery(failed func() bool) *Reader {
	reader.signInFailed = failed
	return reader
}

// WithPackageStorage adds this node's own package storage check to the view.
func (reader *Reader) WithPackageStorage(verified func() bool) *Reader {
	reader.storageVerified = verified
	return reader
}

// Read checks the caller's capability and reads the registry in one snapshot.
// Liveness and the lease expiry are compared on the database clock.
func (reader *Reader) Read(ctx context.Context, session auth.Session) (View, error) {
	if reader == nil || reader.pool == nil || ctx == nil {
		return View{}, ErrUnavailable
	}
	var view View
	err := store.WithTx(ctx, reader.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.GovernanceRead); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		view, err = readView(ctx, tx)
		return err
	})
	if errors.Is(err, ErrForbidden) {
		return View{}, ErrForbidden
	}
	if err != nil {
		return View{}, ErrUnavailable
	}
	if reader.signInFailed != nil && reader.signInFailed() {
		view.Warnings = append(view.Warnings, WarningSignInDiscovery)
	}
	if reader.storageVerified != nil && !reader.storageVerified() {
		view.Warnings = append(view.Warnings, WarningStorageNotVerified)
	}
	view.Warnings = reader.local.appendWarnings(view.Warnings)
	return view, nil
}

type nodeRow struct {
	view        NodeView
	digest      string
	fingerprint []byte
}

func readView(ctx context.Context, tx pgx.Tx) (View, error) {
	view := View{Nodes: []NodeView{}, Warnings: []string{}}
	var digest, holder *string
	var expires *time.Time
	var held, longFree bool
	// A lease is held while it names a node and has not expired. A free lease
	// has been free since it expired or was released; one never held, since the
	// first registered node started.
	if err := tx.QueryRow(ctx, `SELECT (SELECT digest FROM brewmdm_schema_state WHERE singleton), lease.holder_node_id::text, lease.expires_at,
       coalesce(lease.holder_node_id IS NOT NULL AND lease.expires_at > now(), false),
       coalesce(lease.expires_at, (SELECT min(started_at) FROM control_plane_nodes), now()) <= now() - interval '60 seconds',
       (SELECT count(*) FROM mdm_checkin_warnings)
  FROM (SELECT 1) AS one
  LEFT JOIN control_plane_leases AS lease ON lease.name = 'maintenance'`).Scan(&digest, &holder, &expires, &held, &longFree, &view.RefusedDeviceCount); err != nil {
		return View{}, err
	}
	if digest != nil {
		view.CommittedSchemaDigest = *digest
	}
	if held && holder != nil && expires != nil {
		expiry := expires.UTC()
		view.MaintenanceLease = LeaseView{HolderNodeID: holder, ExpiresAt: &expiry}
	}
	// A node that recorded why it was stopping and is no longer live left on
	// purpose, so it is not listed even where its row outlived the process.
	// Live nodes take the limited places first, so rows left by unclean stops
	// cannot hide them. The view still lists its rows oldest first.
	rows, err := tx.Query(ctx, `SELECT node_id::text, host_label, release_version, state, started_at, last_seen_at,
       live, schema_digest, config_fingerprint
  FROM (SELECT *, last_seen_at > now() - interval '30 seconds' AND last_seen_at <= now() AS live
          FROM control_plane_nodes
         WHERE state <> 'draining' OR (last_seen_at > now() - interval '30 seconds' AND last_seen_at <= now())
         ORDER BY live DESC, started_at DESC, node_id
         LIMIT 256) AS listed
 ORDER BY started_at, node_id`)
	if err != nil {
		return View{}, err
	}
	defer rows.Close()
	found := make([]nodeRow, 0, 4)
	for rows.Next() {
		var row nodeRow
		if err := rows.Scan(&row.view.NodeID, &row.view.HostLabel, &row.view.ReleaseVersion, &row.view.State, &row.view.StartedAt,
			&row.view.LastSeenAt, &row.view.Live, &row.digest, &row.fingerprint); err != nil {
			return View{}, err
		}
		found = append(found, row)
	}
	if err := rows.Err(); err != nil {
		return View{}, err
	}
	if len(found) > maximumNodes {
		found = found[:maximumNodes]
	}
	reference := referenceFingerprint(found)
	releases, fingerprints := map[string]struct{}{}, map[string]struct{}{}
	var supersededServing, currentServing bool
	for _, row := range found {
		node := row.view
		node.StartedAt, node.LastSeenAt = node.StartedAt.UTC(), node.LastSeenAt.UTC()
		node.SchemaCurrent = view.CommittedSchemaDigest != "" && row.digest == view.CommittedSchemaDigest
		node.ConfigurationMatches = bytes.Equal(row.fingerprint, reference)
		node.HoldsMaintenanceLease = view.MaintenanceLease.HolderNodeID != nil && *view.MaintenanceLease.HolderNodeID == node.NodeID
		if node.Live {
			releases[node.ReleaseVersion] = struct{}{}
			fingerprints[string(row.fingerprint)] = struct{}{}
			if node.State == string(StateServing) && view.CommittedSchemaDigest != "" {
				currentServing = currentServing || node.SchemaCurrent
				supersededServing = supersededServing || !node.SchemaCurrent
			}
		}
		view.Nodes = append(view.Nodes, node)
	}
	if len(releases) > 1 {
		view.Warnings = append(view.Warnings, WarningMixedRelease)
	}
	if len(fingerprints) > 1 {
		view.Warnings = append(view.Warnings, WarningConfigurationDiffers)
	}
	if !held && longFree {
		view.Warnings = append(view.Warnings, WarningNoLeaseHolder)
	}
	if supersededServing && !currentServing {
		view.Warnings = append(view.Warnings, WarningSupersededWaiting)
	}
	return view, nil
}

// referenceFingerprint is the configuration most live nodes share; when two
// are equally common, the one of the node that started first. With no live
// node, every row is counted. Rows arrive oldest first.
func referenceFingerprint(rows []nodeRow) []byte {
	pick := func(liveOnly bool) []byte {
		counts := map[string]int{}
		var reference []byte
		best := 0
		for _, row := range rows {
			if liveOnly && !row.view.Live {
				continue
			}
			counts[string(row.fingerprint)]++
		}
		for _, row := range rows {
			if liveOnly && !row.view.Live {
				continue
			}
			if count := counts[string(row.fingerprint)]; count > best {
				best, reference = count, row.fingerprint
			}
		}
		return reference
	}
	if reference := pick(true); reference != nil {
		return reference
	}
	return pick(false)
}
