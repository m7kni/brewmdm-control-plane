package nodes_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/packagebucket"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func registryHarness(t *testing.T) (*testdb.Harness, string) {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source), source.HexDigest()
}

func nodeIdentity(digest string, change ...func(*nodes.Identity)) nodes.Identity {
	identity := nodes.Identity{
		NodeID:            uuid.New(),
		HostLabel:         "node-a",
		ReleaseVersion:    "1.2.3",
		SchemaDigest:      digest,
		ConfigFingerprint: sha256.Sum256([]byte("shared configuration")),
		DEKKeyVersions:    []uint32{2, 1},
	}
	for _, apply := range change {
		apply(&identity)
	}
	return identity
}

func startNode(ctx context.Context, t *testing.T, pool *pgxpool.Pool, identity nodes.Identity) *nodes.Registry {
	t.Helper()
	registry, err := nodes.NewRegistry(pool, identity, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewRegistry() error = %v", err)
	}
	if err := registry.Register(ctx); err != nil {
		t.Fatalf("Register() error = %v", err)
	}
	return registry
}

func serveNode(ctx context.Context, t *testing.T, pool *pgxpool.Pool, identity nodes.Identity) *nodes.Registry {
	t.Helper()
	registry := startNode(ctx, t, pool, identity)
	if err := registry.MarkServing(ctx); err != nil {
		t.Fatalf("MarkServing() error = %v", err)
	}
	return registry
}

type storedNode struct {
	state      string
	reason     *string
	secondsOld float64
	startedAt  time.Time
	found      bool
}

func readNode(ctx context.Context, t *testing.T, pool *pgxpool.Pool, id uuid.UUID) storedNode {
	t.Helper()
	var node storedNode
	rows, err := pool.Query(ctx, `SELECT state, drain_reason, extract(epoch FROM now() - last_seen_at)::float8, started_at FROM control_plane_nodes WHERE node_id = $1`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		node.found = true
		if err := rows.Scan(&node.state, &node.reason, &node.secondsOld, &node.startedAt); err != nil {
			t.Fatal(err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return node
}

// lastSeen moves a node's last heartbeat into the past, which is what a
// process that stopped without a clean stop looks like after that long.
func lastSeen(ctx context.Context, t *testing.T, pool *pgxpool.Pool, id uuid.UUID, ago string) {
	t.Helper()
	tag, err := pool.Exec(ctx, `UPDATE control_plane_nodes SET last_seen_at = now() - $2::interval WHERE node_id = $1`, id, ago)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("move last heartbeat of %s: rows = %d, error = %v", id, tag.RowsAffected(), err)
	}
}

func seedOwner(ctx context.Context, t *testing.T, pool *pgxpool.Pool) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	seedSession(ctx, t, pool, sessionID, userID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

func seedSession(ctx context.Context, t *testing.T, pool *pgxpool.Pool, sessionID, userID uuid.UUID) {
	t.Helper()
	token, csrf := sha256.Sum256([]byte("nodes-token-"+sessionID.String())), sha256.Sum256([]byte("nodes-csrf-"+sessionID.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp() - interval '2 hours',clock_timestamp() - interval '2 hours',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
}

// seedCustomRole is a signed-in person whose custom role holds exactly
// capabilities.
func seedCustomRole(ctx context.Context, t *testing.T, pool *pgxpool.Pool, capabilities ...authz.Capability) auth.Session {
	t.Helper()
	creator, role, user, session := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	// One transaction: a custom role and its capabilities are checked together.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed custom role session: %v", err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, creator)
	exec(`INSERT INTO custom_roles(id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at) VALUES ($1, $2, 1, $3, clock_timestamp(), $3, clock_timestamp())`, role, "Nodes role "+role.String()[:8], creator)
	for _, capability := range capabilities {
		exec(`INSERT INTO custom_role_capabilities(role_id, capability) VALUES ($1, $2)`, role, string(capability))
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,custom_role_id,limited) SELECT id,'custom',$2,false FROM person`, user, role)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	seedSession(ctx, t, pool, session, user)
	return auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

func findNode(t *testing.T, view nodes.View, id uuid.UUID) nodes.NodeView {
	t.Helper()
	for _, node := range view.Nodes {
		if node.NodeID == id.String() {
			return node
		}
	}
	t.Fatalf("node %s is missing from the view: %#v", id, view.Nodes)
	return nodes.NodeView{}
}

func TestNodeRegistersServesHeartbeatsAndLeavesOnACleanStop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	identity := nodeIdentity(digest)

	registry := startNode(ctx, t, pool, identity)
	if stored := readNode(ctx, t, pool, identity.NodeID); !stored.found || stored.state != "starting" || stored.reason != nil {
		t.Fatalf("registered node = %#v, want a starting row", stored)
	}
	if err := registry.Ready(ctx); !errors.Is(err, nodes.ErrNotServing) {
		t.Fatalf("Ready() while starting = %v, want ErrNotServing", err)
	}

	if err := registry.MarkServing(ctx); err != nil {
		t.Fatalf("MarkServing() error = %v", err)
	}
	started := readNode(ctx, t, pool, identity.NodeID)
	if started.state != "serving" || registry.State() != nodes.StateServing {
		t.Fatalf("serving node = %#v, process state %q", started, registry.State())
	}
	if err := registry.Ready(ctx); err != nil {
		t.Fatalf("Ready() while serving = %v", err)
	}

	lastSeen(ctx, t, pool, identity.NodeID, "20 seconds")
	observation, err := registry.Heartbeat(ctx)
	if err != nil {
		t.Fatalf("Heartbeat() error = %v", err)
	}
	if observation.CommittedSchemaDigest != digest || observation.LiveNodes != 1 || observation.OtherLiveServing != 0 {
		t.Fatalf("Heartbeat() = %#v, want the committed digest and this node alone", observation)
	}
	if beat := readNode(ctx, t, pool, identity.NodeID); beat.secondsOld > 5 || !beat.startedAt.Equal(started.startedAt) {
		t.Fatalf("heartbeat left the row %#v, want a fresh last-seen time and the same start time", beat)
	}

	if err := registry.Deregister(ctx); err != nil {
		t.Fatalf("Deregister() error = %v", err)
	}
	if stored := readNode(ctx, t, pool, identity.NodeID); stored.found {
		t.Fatalf("clean stop left the row %#v", stored)
	}
}

func TestANodeThatStopsWithoutACleanStopIsNotLiveAfterThirtySeconds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	owner := seedOwner(ctx, t, pool)
	survivor := serveNode(ctx, t, pool, nodeIdentity(digest))
	// The second node serves and then stops answering: no clean stop, no
	// further heartbeat.
	lost := nodeIdentity(digest, func(identity *nodes.Identity) { identity.HostLabel = "node-b" })
	serveNode(ctx, t, pool, lost)
	reader := nodes.NewReader(pool)

	for _, step := range []struct {
		ago  string
		live bool
	}{{"29 seconds", true}, {"31 seconds", false}} {
		lastSeen(ctx, t, pool, lost.NodeID, step.ago)
		view, err := reader.Read(ctx, owner)
		if err != nil {
			t.Fatalf("Read() error = %v", err)
		}
		if node := findNode(t, view, lost.NodeID); node.Live != step.live || node.State != "serving" {
			t.Fatalf("node last seen %s ago = %#v, want live %v and its last state", step.ago, node, step.live)
		}
		if node := findNode(t, view, survivor.NodeID()); !node.Live {
			t.Fatalf("heartbeating node = %#v, want live", node)
		}
		other, err := survivor.OtherLiveServing(ctx)
		if err != nil || other != step.live {
			t.Fatalf("OtherLiveServing() with the other node last seen %s ago = %v, %v; want %v", step.ago, other, err, step.live)
		}
		observation, err := survivor.Heartbeat(ctx)
		wantLive := int64(1)
		if step.live {
			wantLive = 2
		}
		if err != nil || observation.LiveNodes != wantLive {
			t.Fatalf("Heartbeat() with the other node last seen %s ago = %#v, %v; want %d live", step.ago, observation, err, wantLive)
		}
	}
}

func TestReadinessFailsForADrainingNodeAndAReadOnlySession(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()

	draining := serveNode(ctx, t, pool, nodeIdentity(digest))
	if err := draining.BeginDrain(ctx, nodes.DrainShutdown); err != nil {
		t.Fatalf("BeginDrain() error = %v", err)
	}
	stored := readNode(ctx, t, pool, draining.NodeID())
	if stored.state != "draining" || stored.reason == nil || *stored.reason != "shutdown" {
		t.Fatalf("draining node = %#v, want draining for shutdown", stored)
	}
	if err := draining.Ready(ctx); !errors.Is(err, nodes.ErrNotServing) {
		t.Fatalf("Ready() while draining = %v, want ErrNotServing", err)
	}
	// A late listen does not put a draining node back in service.
	if err := draining.MarkServing(ctx); err != nil || draining.State() != nodes.StateDraining {
		t.Fatalf("MarkServing() on a draining node = %v, state %q", err, draining.State())
	}
	if err := draining.BeginDrain(ctx, "restart"); err == nil {
		t.Fatal("BeginDrain() accepted a reason outside the closed list")
	}

	// A session on a demoted primary is read-only: the node serves, the
	// database answers, and readiness still fails.
	config := pool.Config()
	config.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	readOnly, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(readOnly.Close)
	demoted, err := nodes.NewRegistry(readOnly, nodeIdentity(digest), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	nodes.SetStateForTest(demoted, nodes.StateServing)
	if err := demoted.Ready(ctx); !errors.Is(err, nodes.ErrReadOnly) {
		t.Fatalf("Ready() on a read-only session = %v, want ErrReadOnly", err)
	}
	readOnly.Close()
	if err := demoted.Ready(ctx); err == nil || errors.Is(err, nodes.ErrReadOnly) {
		t.Fatalf("Ready() without a database = %v, want the database failure", err)
	}
}

func TestAHeartbeatRestoresARemovedRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	started := serveNode(ctx, t, pool, nodeIdentity(digest))

	before := readNode(ctx, t, pool, started.NodeID())
	if _, err := pool.Exec(ctx, `DELETE FROM control_plane_nodes WHERE node_id = $1`, started.NodeID()); err != nil {
		t.Fatal(err)
	}
	if _, err := started.Heartbeat(ctx); err != nil {
		t.Fatalf("Heartbeat() after the row was removed = %v", err)
	}
	if after := readNode(ctx, t, pool, started.NodeID()); !after.found || after.state != "serving" || !after.startedAt.Equal(before.startedAt) {
		t.Fatalf("restored row = %#v, want the serving node with its start time %s", after, before.startedAt)
	}
}

func TestIdentityIsCheckedBeforeTheFirstWrite(t *testing.T) {
	t.Parallel()
	harness, digest := registryHarness(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, change := range map[string]func(*nodes.Identity){
		"no node id":            func(identity *nodes.Identity) { identity.NodeID = uuid.Nil },
		"unprintable host":      func(identity *nodes.Identity) { identity.HostLabel = "node\x00a" },
		"empty host":            func(identity *nodes.Identity) { identity.HostLabel = "" },
		"empty release":         func(identity *nodes.Identity) { identity.ReleaseVersion = "" },
		"malformed digest":      func(identity *nodes.Identity) { identity.SchemaDigest = "ABC" },
		"no key version":        func(identity *nodes.Identity) { identity.DEKKeyVersions = nil },
		"three key versions":    func(identity *nodes.Identity) { identity.DEKKeyVersions = []uint32{3, 2, 1} },
		"key version too large": func(identity *nodes.Identity) { identity.DEKKeyVersions = []uint32{1 << 31} },
	} {
		if _, err := nodes.NewRegistry(harness.ApplicationPool(), nodeIdentity(digest, change), logger); err == nil {
			t.Errorf("NewRegistry() accepted an identity with %s", name)
		}
	}
	for hostname, want := range map[string]string{
		"node-a.example.test": "node-a.example.test",
		"n\xc3\xb8de\x00-\tb": "nde-b",
		"":                    "unknown",
		"\x01\x02":            "unknown",
	} {
		if got := nodes.HostLabel(hostname); got != want {
			t.Errorf("HostLabel(%q) = %q, want %q", hostname, got, want)
		}
	}
	if got := nodes.HostLabel(strings.Repeat("a", 300)); len(got) != 255 {
		t.Errorf("HostLabel() kept %d bytes of a 300-byte name, want 255", len(got))
	}
}

func TestASingleNodeReadsAsOneRowWithNoWarningsAndNoStoredSecrets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	owner := seedOwner(ctx, t, pool)
	node := serveNode(ctx, t, pool, nodeIdentity(digest))

	view, err := nodes.NewReader(pool).Read(ctx, owner)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if view.CommittedSchemaDigest != digest || len(view.Nodes) != 1 || len(view.Warnings) != 0 ||
		view.MaintenanceLease.HolderNodeID != nil || view.MaintenanceLease.ExpiresAt != nil {
		t.Fatalf("single-node view = %#v, want one node, no warnings and a free lease", view)
	}
	only := view.Nodes[0]
	if only.NodeID != node.NodeID().String() || only.HostLabel != "node-a" || only.ReleaseVersion != "1.2.3" || only.State != "serving" ||
		!only.Live || !only.SchemaCurrent || !only.ConfigurationMatches || only.HoldsMaintenanceLease || only.StartedAt.IsZero() || only.LastSeenAt.IsZero() {
		t.Fatalf("single node = %#v", only)
	}

	// The warning is this node's own, and goes once its bucket was checked.
	for _, verified := range []bool{false, true} {
		answer, err := nodes.NewReader(pool).WithPackageStorage(func() bool { return verified }).Read(ctx, owner)
		if err != nil || slices.Contains(answer.Warnings, nodes.WarningStorageNotVerified) == verified {
			t.Fatalf("warnings with storage verified %t = %v, %v", verified, answer.Warnings, err)
		}
	}

	var local nodes.LocalHealth
	reader := nodes.NewReader(pool).WithLocalHealth(&local)
	check := func(want ...string) {
		t.Helper()
		view, err := reader.Read(ctx, owner)
		if err != nil || !slices.Equal(view.Warnings, want) {
			t.Fatalf("local warnings = %v, %v want %v", view.Warnings, err, want)
		}
	}
	local.Catalogue.Observe(packagebucket.ErrNoRoom)
	local.Updates.Observe(packagebucket.ErrNoRoom)
	check(nodes.WarningPackageFull)
	local.Catalogue.Observe(nil)
	check(nodes.WarningPackageFull)
	local.Updates.Observe(packagebucket.ErrNotWritable)
	check(nodes.WarningPackageUnwritable)
	local.Updates.Observe(nil)
	check()
	local.DatabaseFull.Store(true)
	check(nodes.WarningDatabaseFull)
	check(nodes.WarningDatabaseFull)
	failed := true
	reader.WithSignInDiscovery(func() bool { return failed })
	local.ClockStep.Store(true)
	check(nodes.WarningSignInDiscovery, nodes.WarningDatabaseFull, nodes.WarningClockStep)
	failed = false
	local.ClockStep.Store(false)
	check(nodes.WarningDatabaseFull)

	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(encoded, &document); err != nil {
		t.Fatal(err)
	}
	if got := sortedKeys(document); !slices.Equal(got, []string{"committedSchemaDigest", "maintenanceLease", "nodes", "warnings"}) {
		t.Fatalf("view members = %v", got)
	}
	if got := sortedKeys(document["maintenanceLease"].(map[string]any)); !slices.Equal(got, []string{"expiresAt", "holderNodeId"}) {
		t.Fatalf("lease members = %v", got)
	}
	// The configuration fingerprint and the key versions are compared on the
	// server and never leave it.
	want := []string{"configurationMatches", "holdsMaintenanceLease", "hostLabel", "lastSeenAt", "live", "nodeId", "releaseVersion", "schemaCurrent", "startedAt", "state"}
	if got := sortedKeys(document["nodes"].([]any)[0].(map[string]any)); !slices.Equal(got, want) {
		t.Fatalf("node members = %v, want %v", got, want)
	}
}

func sortedKeys(document map[string]any) []string {
	keys := make([]string, 0, len(document))
	for key := range document {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

func TestViewWarnsOfMixedReleasesAndDifferingConfigurationAmongLiveNodes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	owner := seedOwner(ctx, t, pool)
	reader := nodes.NewReader(pool)
	first := serveNode(ctx, t, pool, nodeIdentity(digest))
	second := serveNode(ctx, t, pool, nodeIdentity(digest, func(identity *nodes.Identity) { identity.HostLabel = "node-b" }))
	odd := serveNode(ctx, t, pool, nodeIdentity(digest, func(identity *nodes.Identity) {
		identity.HostLabel, identity.ReleaseVersion = "node-c", "1.2.4"
		identity.ConfigFingerprint = sha256.Sum256([]byte("another configuration"))
		identity.SchemaDigest = strings.Repeat("0", 64)
	}))

	view, err := reader.Read(ctx, owner)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if !slices.Equal(view.Warnings, []string{nodes.WarningMixedRelease, nodes.WarningConfigurationDiffers}) {
		t.Fatalf("warnings = %v, want mixed-release then configuration-differs", view.Warnings)
	}
	for _, warning := range view.Warnings {
		if !slices.Contains(nodes.Warnings(), warning) {
			t.Fatalf("warning %q is outside the closed list", warning)
		}
	}
	for id, want := range map[uuid.UUID]bool{first.NodeID(): true, second.NodeID(): true, odd.NodeID(): false} {
		if node := findNode(t, view, id); node.ConfigurationMatches != want || node.SchemaCurrent != want {
			t.Fatalf("node %s = %#v, want configuration and schema match %v", node.HostLabel, node, want)
		}
	}

	// A node that is no longer live raises no warning: it serves nothing,
	// and its row goes within a day.
	lastSeen(ctx, t, pool, odd.NodeID(), "45 seconds")
	view, err = reader.Read(ctx, owner)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if len(view.Warnings) != 0 || len(view.Nodes) != 3 || findNode(t, view, odd.NodeID()).Live {
		t.Fatalf("view with the odd node lost = %#v, want three rows and no warnings", view)
	}
}

// Rows of processes that stopped uncleanly stay for a day. They must not push
// the nodes that are serving out of the view.
func TestViewKeepsLiveNodesWhenDeadRowsFillIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	owner := seedOwner(ctx, t, pool)
	for range 256 {
		dead := startNode(ctx, t, pool, nodeIdentity(digest))
		lastSeen(ctx, t, pool, dead.NodeID(), "1 hour")
	}
	live := serveNode(ctx, t, pool, nodeIdentity(digest))
	view, err := nodes.NewReader(pool).Read(ctx, owner)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if len(view.Nodes) != 256 || !findNode(t, view, live.NodeID()).Live || view.Nodes[255].NodeID != live.NodeID().String() {
		t.Fatalf("view of %d rows does not list the live node last by start time", len(view.Nodes))
	}
}

func TestViewNamesTheMaintenanceLeaseHolderOnlyWhileTheLeaseIsUnexpired(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	owner := seedOwner(ctx, t, pool)
	reader := nodes.NewReader(pool)
	holder := serveNode(ctx, t, pool, nodeIdentity(digest))
	other := serveNode(ctx, t, pool, nodeIdentity(digest, func(identity *nodes.Identity) { identity.HostLabel = "node-b" }))

	for _, step := range []struct {
		expiry string
		held   bool
	}{{"30 seconds", true}, {"-1 seconds", false}} {
		if _, err := pool.Exec(ctx, `UPDATE control_plane_leases SET holder_node_id = $1, generation = generation + 1, acquired_at = now(), expires_at = now() + $2::interval WHERE name = 'maintenance'`, holder.NodeID(), step.expiry); err != nil {
			t.Fatal(err)
		}
		view, err := reader.Read(ctx, owner)
		if err != nil {
			t.Fatalf("Read() error = %v", err)
		}
		if named := view.MaintenanceLease.HolderNodeID != nil && *view.MaintenanceLease.HolderNodeID == holder.NodeID().String() && view.MaintenanceLease.ExpiresAt != nil; named != step.held {
			t.Fatalf("lease expiring in %s = %#v, want holder named %v", step.expiry, view.MaintenanceLease, step.held)
		}
		if findNode(t, view, holder.NodeID()).HoldsMaintenanceLease != step.held || findNode(t, view, other.NodeID()).HoldsMaintenanceLease {
			t.Fatalf("lease expiring in %s: nodes = %#v", step.expiry, view.Nodes)
		}
	}
}

func TestReadingTheRegistryNeedsGovernanceRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	serveNode(ctx, t, pool, nodeIdentity(digest))
	reader := nodes.NewReader(pool)

	if view, err := reader.Read(ctx, seedCustomRole(ctx, t, pool, authz.GovernanceRead)); err != nil || len(view.Nodes) != 1 {
		t.Fatalf("Read() with governance.read = %#v, %v", view, err)
	}
	if view, err := reader.Read(ctx, seedCustomRole(ctx, t, pool, authz.FleetRead)); !errors.Is(err, nodes.ErrForbidden) || len(view.Nodes) != 0 {
		t.Fatalf("Read() without governance.read = %#v, %v; want ErrForbidden and nothing read", view, err)
	}
	if _, err := reader.Read(ctx, auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: authz.GeneralSession}); !errors.Is(err, nodes.ErrForbidden) {
		t.Fatalf("Read() with an unknown session = %v, want ErrForbidden", err)
	}
}

func TestViewCountsCurrentDevicesWithCheckInWarnings(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h, _ := registryHarness(t)
	pool := h.ApplicationPool()
	owner := seedOwner(ctx, t, pool)
	for _, channel := range []string{"first", "second", "third"} {
		generation, id := uuid.New(), uuid.New()
		for _, q := range []struct {
			statement string
			args      []any
		}{
			{`INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,$2)`, []any{channel, generation}},
			{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'com.apple.mgmt.test','magic','00',1)`, []any{id, channel}},
			{`INSERT INTO mdm_enrolment_refusals(enrolment_id,authentication_generation,reason,repeated) VALUES($1,$2,'request',$3)`, []any{id, generation, channel != "third"}},
		} {
			if _, err := h.MigrationPool().Exec(ctx, q.statement, q.args...); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(want int) {
		t.Helper()
		view, err := nodes.NewReader(pool).Read(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(view)
		if err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Count int `json:"refusedDeviceCount"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil || wire.Count != want {
			t.Fatalf("got %d devices, want %d: %v", wire.Count, want, err)
		}
	}
	check(2)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE device_channel_id='first'`); err != nil {
		t.Fatal(err)
	}
	check(1)
	// Retirement must hide an existing warning even while the channel is enabled.
	if _, err := h.MigrationPool().Exec(ctx, `WITH receipt AS (
 INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
 SELECT gen_random_uuid(),sha256(id::text::bytea),$1,sha256(id::text::bytea),id,device_channel_id,clock_timestamp(),1,1,1,0 FROM mdm_enrolments WHERE device_channel_id='second' RETURNING id,device_channel_id)
 INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) SELECT device_channel_id,id,clock_timestamp() FROM receipt`, owner.UserID); err != nil {
		t.Fatal(err)
	}
	check(0)
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_retired_device_channels WHERE device_channel_id='second'`); err != nil {
		t.Fatal(err)
	}
	check(1)
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolment_refusals`); err != nil {
		t.Fatal(err)
	}
	check(0)
}
