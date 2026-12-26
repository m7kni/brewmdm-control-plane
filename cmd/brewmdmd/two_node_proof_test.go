//go:build two_node_proof

package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
	"github.com/testcontainers/testcontainers-go"
)

const (
	// twoNodeRecovery bounds everything that must work again after a node dies.
	// The lease alone may take 45 seconds to move.
	twoNodeRecovery = 60 * time.Second

	twoNodeSessionLabel = "org.testcontainers.sessionId"
	twoNodeSecrets      = "/run/two-node"
)

type twoNodeProcess struct {
	index     int
	container string
	address   string
	id        uuid.UUID
}

type twoNodeLease struct {
	holder     uuid.UUID
	generation int64
}

// TestTwoNodesBehindRoundRobinFront runs proveTwoNodes on one pair of package
// directories that both nodes mount.
func TestTwoNodesBehindRoundRobinFront(t *testing.T) { proveTwoNodes(t, false, false) }

// TestTwoNodesOnObjectStorage runs proveTwoNodes on a bucket. The nodes have no
// directory in common.
func TestTwoNodesOnObjectStorage(t *testing.T) { proveTwoNodes(t, true, false) }

// proveTwoNodes is a focused hosted check, run by `just test-two-nodes`. It
// starts two nodes of the built image on one database and one package storage,
// behind a front that spreads consecutive requests of one enrolment over both.
// It then kills the node that holds the maintenance lease while two enrolments
// are half done.
//
// The database is one server throughout. A deployment must supply a highly
// available PostgreSQL itself; losing the database is not tested here.
func proveTwoNodes(t *testing.T, objectStorage, haproxy bool) {
	image := os.Getenv("BREWMDM_TWO_NODE_IMAGE")
	if image == "" || runtime.GOOS != "linux" {
		t.Fatal("run this through `just test-two-nodes` on Linux: it needs a built image and shares its own network namespace with the nodes")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 11*time.Minute)
	defer cancel()

	// The fixture also imports a synthetic push certificate, so profiles issue.
	h, _, runtimeRef, _ := hostRenewalFixture(t)
	addresses := []string{twoNodeAddress(t), twoNodeAddress(t)}
	front := startTwoNodeFront(t, addresses)
	redirect := front.origin() + "/api/v1/auth/oidc/callback"
	const ownerEmail = "first-owner@example.test"
	provider := startFixtureIdentityProvider(t, redirect, ordinaryOIDCOwnerSubject, map[string]map[string]any{
		ordinaryOIDCOwnerSubject: {"email": ownerEmail, "email_verified": true},
	})
	telemetry := &twoNodeTelemetry{}
	sink := httptest.NewServer(telemetry.serve(t))
	t.Cleanup(sink.Close)

	database := startBinaryProofDatabaseRelay(t, h)
	values := servingEnvironment(provider.server.URL)
	maps.Copy(values, map[string]string{
		config.OIDCRedirectURIKey:                             redirect,
		config.OIDCInitialOwnerEmailKey:                       ownerEmail,
		"BREWMDM_PUBLIC_ORIGIN":                               front.origin(),
		"BREWMDM_DEPLOYMENT_ENVIRONMENT":                      "development", // permits loopback PostgreSQL without TLS
		"BREWMDM_DATABASE_URL":                                binaryProofDatabaseURL(h.ApplicationPool(), database),
		"BREWMDM_MIGRATION_DATABASE_URL":                      binaryProofDatabaseURL(h.MigrationPool(), database),
		"BREWMDM_RECEIPT_MAINTENANCE_DATABASE_URL":            binaryProofDatabaseURL(h.ReceiptMaintenancePool(), database),
		"BREWMDM_ENDPOINT_UPDATE_PACKAGE_ROOT":                "/var/lib/brewmdm/endpoint-update-packages",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION": "1",
		"BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY":         recoveryFixtureKey(0x23),
		"BREWMDM_MDM_ENABLED":                                 "true",
		"BREWMDM_MDM_TOPIC":                                   "com.apple.mgmt.fixture",
		"BREWMDM_MDM_ASSET_ORIGIN":                            "https://assets.example.test",
		"BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE":                twoNodeSecrets + "/scep.json",
		"BREWMDM_MDM_SCEP_CA_SECRET_VERSION":                  "1",
		"SSL_CERT_FILE":                                       twoNodeSecrets + "/provider-ca.pem",
		"OTEL_EXPORTER_OTLP_ENDPOINT":                         sink.URL,
		"HTTP_PROXY":                                          sink.URL,
		"HTTPS_PROXY":                                         sink.URL,
	})
	authority, err := os.ReadFile(runtimeRef) // #nosec G304 -- synthetic hierarchy in this test's directory.
	if err != nil {
		t.Fatal("read the synthetic SCEP hierarchy")
	}
	secrets := twoNodeSecretArchive(t, map[string][]byte{
		"provider-ca.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: provider.server.Certificate().Raw}),
		"scep.json":       authority,
	})

	fixture := &twoNodeFixture{t: t, telemetry: telemetry, front: front, provider: provider, database: h.AdminPool(), image: image, namespace: twoNodeNetworkNamespace(ctx, t), values: values, secrets: secrets}
	shared := twoNodeVolumes(ctx, t)
	volumes := [][]string{shared, shared}
	var bucket *twoNodeBucket
	if objectStorage {
		volumes[1] = twoNodeVolumes(ctx, t)
		bucket = fixture.moveToBucket(ctx, t, volumes[0], addresses[0])
	}
	nodes := make([]*twoNodeProcess, len(addresses))
	for index, address := range addresses {
		// One at a time, so that each new registry row is known to be this node's.
		nodes[index] = fixture.startNode(ctx, t, volumes[index], address, index)
	}
	if bucket != nil {
		bucket.requireMoved(ctx, t)
	}
	if haproxy {
		fixture.startHAProxy(ctx, t, addresses)
	}
	health, stopHealth := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		front.watch(health)
	}()
	defer func() {
		stopHealth()
		<-watched
	}()

	// Both nodes up: one enrolment's requests land on both.
	first, err := fixture.journey(ctx, nil)
	if err != nil {
		t.Fatalf("both nodes serving: %v", err)
	}
	if err := front.requireSplit(first); err != nil {
		t.Fatal(err)
	}
	for _, flow := range []string{first.agent.flow, first.apple.flow} {
		served := front.servedBy(flow)
		t.Logf("evidence: both nodes served the %s enrolment: node 0 answered %d requests, node 1 answered %d", strings.Fields(flow)[0], served[0], served[1])
	}
	if refused := front.refused(); len(refused) != 0 {
		t.Fatalf("the front refused requests while both nodes served: %v", refused)
	}
	t.Log("evidence: the agent's completion, repeated through the other node, returned the first receipt, and the Mac is enrolled once")

	// Control: the split check must refuse a journey that one node served.
	front.pin(0)
	single, err := fixture.journey(ctx, nil)
	if err != nil {
		t.Fatalf("the front pinned to node 0: %v", err)
	}
	front.pin(-1)
	refusedSplit := front.requireSplit(single)
	if refusedSplit == nil {
		t.Fatal("the split check accepted enrolments from a front pinned to one node")
	}
	t.Logf("evidence: control, the front pinned to node 0 failed the split check: %v", refusedSplit)

	lease, err := fixture.awaitLease(ctx, func(twoNodeLease) bool { return true })
	if err != nil {
		t.Fatalf("no node holds the maintenance lease: %v", err)
	}
	holder := slices.IndexFunc(nodes, func(node *twoNodeProcess) bool { return node.id == lease.holder })
	if holder < 0 {
		t.Fatal("the maintenance lease is held by neither node")
	}
	killed, survivor := nodes[holder], nodes[1-holder]

	// Shared storage, both ways round. The second package goes in through the
	// node that is about to die.
	if err := fixture.transferPackage(ctx, first, "7.0.0", survivor.index, killed.index); err != nil {
		t.Fatalf("package through node %d and out of node %d: %v", survivor.index, killed.index, err)
	}
	if err := fixture.transferPackage(ctx, first, "7.0.1", killed.index, survivor.index); err != nil {
		t.Fatalf("package through node %d and out of node %d: %v", killed.index, survivor.index, err)
	}
	t.Log("evidence: a package uploaded through each node downloaded whole through the other")
	if bucket != nil {
		bucket.requireOneObject(ctx, t, first, "7.0.0", killed.index)
		bucket.requireOtherBucketRefused(ctx, t, first.owner)
	}

	// Scheduled work for the survivor: a command nobody will poll for. It is
	// made overdue only after the kill, so only the next holder can park it.
	overdue, err := first.owner.queueDeviceInformation(ctx, first.apple.enrolment)
	if err != nil {
		t.Fatalf("queue the command for the scheduled sweep: %v", err)
	}

	recovery, stopRecovery := context.WithCancel(ctx)
	defer stopRecovery()
	var died time.Time
	var stale uuid.UUID
	interrupted, err := fixture.journey(recovery, func() error {
		current, err := fixture.lease(recovery)
		if err != nil {
			return err
		}
		if current != lease {
			return errors.New("the lease moved before the kill")
		}
		if _, err := twoNodeDocker(recovery, nil, nil, "kill", "--signal", "KILL", killed.container); err != nil {
			return err
		}
		died = time.Now()
		time.AfterFunc(twoNodeRecovery, stopRecovery)
		stale, err = fixture.seedScheduledWork(recovery, killed.id, overdue)
		return err
	})
	if err != nil {
		t.Fatalf("enrolments interrupted by the kill: %v", err)
	}
	t.Logf("evidence: the enrolments that were half done when node %d was killed finished on node %d after %s", killed.index, survivor.index, time.Since(died).Round(time.Millisecond))
	t.Logf("evidence: the killed node answered %d requests of the interrupted agent enrolment and %d of the Apple one", front.servedBy(interrupted.agent.flow)[killed.index], front.servedBy(interrupted.apple.flow)[killed.index])

	after, err := fixture.journey(recovery, nil)
	if err != nil {
		t.Fatalf("one node left: %v", err)
	}
	for _, flow := range []string{after.owner.flow, after.agent.flow, after.apple.flow} {
		if served := front.servedBy(flow); served[killed.index] != 0 || served[survivor.index] == 0 {
			t.Fatalf("a journey after the kill was not served by the survivor alone: %v", served)
		}
	}
	if err := fixture.downloadPackage(recovery, first.agent, "7.0.1", survivor.index); err != nil {
		t.Fatalf("the killed node's package from the survivor: %v", err)
	}
	t.Logf("evidence: every path passed again, with fresh devices, %s after the kill", time.Since(died).Round(time.Millisecond))

	moved, err := fixture.awaitLease(recovery, func(current twoNodeLease) bool { return current.holder == survivor.id })
	if err != nil {
		t.Fatalf("the maintenance lease did not move to the survivor: %v", err)
	}
	if moved.generation != lease.generation+1 {
		t.Fatalf("the lease moved from generation %d to %d, want one takeover", lease.generation, moved.generation)
	}
	t.Logf("evidence: the lease moved from node %d to node %d, generation %d to %d, within %s", killed.index, survivor.index, lease.generation, moved.generation, time.Since(died).Round(time.Millisecond))
	if err := fixture.awaitScheduledWork(recovery, stale, overdue); err != nil {
		t.Fatalf("no scheduled sweep ran on the survivor: %v", err)
	}
	t.Logf("evidence: the survivor's scheduled sweeps parked an overdue command and removed a stale node row, within %s", time.Since(died).Round(time.Millisecond))

	// A clean stop deletes the node's row. The killed node's must still say it
	// was serving.
	var state string
	if err := fixture.database.QueryRow(ctx, `SELECT state FROM control_plane_nodes WHERE node_id=$1`, killed.id).Scan(&state); err != nil || state != "serving" {
		t.Fatalf("the killed node stopped cleanly: state=%q err=%v", state, err)
	}
	refused := front.refused()
	t.Logf("evidence: during the outage the front answered 502 %d times and 503 %d times; fixture clients tried again after both", refused[http.StatusBadGateway], refused[http.StatusServiceUnavailable])

	// Control: the same journey with the same deadline must fail when the front
	// cannot leave the dead node.
	front.pin(killed.index)
	control, stopControl := context.WithTimeout(ctx, twoNodeRecovery)
	defer stopControl()
	began := time.Now()
	dead, err := fixture.journey(control, nil)
	var refusal twoNodeRefusal
	if err == nil || !errors.As(err, &refusal) || refusal.status != http.StatusBadGateway {
		t.Fatalf("the control run pinned to the killed node must fail on the front's 502: %v", err)
	}
	if served := front.servedBy(dead.owner.flow); len(served) != 0 {
		t.Fatalf("the control run reached a node: %v", served)
	}
	t.Logf("evidence: control, the same journey pinned to the killed node failed after %s: %v", time.Since(began).Round(time.Second), err)
	front.pin(-1)
	released, stopReleased := context.WithTimeout(ctx, twoNodeRecovery)
	defer stopReleased()
	if _, err := fixture.journey(released, nil); err != nil {
		t.Fatalf("the journey must pass again once the front is unpinned: %v", err)
	}
	t.Log("evidence: control, the same journey passed again once the front could leave the killed node")
}

// requireSplit reports an enrolment of journey whose requests one node served
// alone.
func (front *twoNodeFront) requireSplit(journey twoNodeJourney) error {
	for _, flow := range []string{journey.agent.flow, journey.apple.flow} {
		if served := front.servedBy(flow); served[0] == 0 || served[1] == 0 {
			return fmt.Errorf("one node served every request of an enrolment: %v", served)
		}
	}
	return nil
}

// twoNodeAddress reserves a loopback port the node binds later.
func twoNodeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("reserve a node's loopback port")
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().String()
}

// twoNodeDocker runs the Docker CLI. Values travel in env, never in args.
func twoNodeDocker(ctx context.Context, stdin io.Reader, env []string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, "docker", args...) // #nosec G204 -- fixed subcommands with this test's own names.
	command.Env = append(os.Environ(), env...)
	command.Stdin = stdin
	var output, diagnostics bytes.Buffer
	command.Stdout, command.Stderr = &output, &diagnostics
	if err := command.Run(); err != nil {
		return "", fmt.Errorf("docker %s: %w: %s", args[0], err, strings.TrimSpace(diagnostics.String()))
	}
	return strings.TrimSpace(output.String()), nil
}

var twoNodeContainerMount = regexp.MustCompile(`/containers/([0-9a-f]{64})/(?:hostname|hosts|resolv\.conf)`)

// twoNodeNetworkNamespace names the network the nodes join, which is this
// process's own: the database relay, the provider, the front and the nodes then
// share one loopback interface. A fleet job is itself a container.
func twoNodeNetworkNamespace(ctx context.Context, t *testing.T) string {
	t.Helper()
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal("read this process's mounts")
	}
	found := twoNodeContainerMount.FindSubmatch(mounts)
	if found == nil {
		return "host"
	}
	own := string(found[1])
	if running, err := twoNodeDocker(ctx, nil, nil, "inspect", "--type", "container", "--format", "{{.State.Running}}", own); err != nil || running != "true" {
		t.Fatalf("this container is not known to the Docker daemon it uses: %v", err)
	}
	return "container:" + own
}

// twoNodeVolumes creates one pair of package directories. An empty volume takes
// the owner and mode of the image's directory.
func twoNodeVolumes(ctx context.Context, t *testing.T) []string {
	t.Helper()
	var mounts []string
	for _, store := range []string{"endpoint-update-packages", "package-catalogue"} {
		name := "two-node-" + store + "-" + uuid.NewString()
		if _, err := twoNodeDocker(ctx, nil, nil, "volume", "create", "--label", twoNodeSessionLabel+"="+testcontainers.SessionID(), name); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			step, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if _, err := twoNodeDocker(step, nil, nil, "volume", "rm", name); err != nil {
				t.Errorf("remove a package volume: %v", err)
			}
		})
		mounts = append(mounts, "--volume", name+":/var/lib/brewmdm/"+store)
	}
	return mounts
}

// twoNodeSecretArchive holds the files each node reads, owned by the image's
// user. They are copied in because a job's own files are not on the Docker host.
func twoNodeSecretArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	const user = 65532
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	directory := strings.TrimPrefix(twoNodeSecrets, "/")
	if err := writer.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: directory + "/", Mode: 0o700, Uid: user, Gid: user}); err != nil {
		t.Fatal(err)
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		header := &tar.Header{Typeflag: tar.TypeReg, Name: directory + "/" + name, Mode: 0o600, Uid: user, Gid: user, Size: int64(len(files[name]))}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// launch starts one container of the image and waits for nothing.
func (fixture *twoNodeFixture) launch(ctx context.Context, t *testing.T, volumes []string, address string, index int) *twoNodeProcess {
	t.Helper()
	node := &twoNodeProcess{index: index, address: address, container: fmt.Sprintf("two-node-%d-%s", index, uuid.NewString())}
	args := []string{"create", "--pull", "never", "--name", node.container, "--network", fixture.namespace, "--label", twoNodeSessionLabel + "=" + testcontainers.SessionID()}
	args = append(args, volumes...)
	own := maps.Clone(fixture.values)
	own["BREWMDM_HTTP_ADDR"] = address
	var env []string
	for _, key := range slices.Sorted(maps.Keys(own)) {
		args, env = append(args, "--env", key), append(env, key+"="+own[key])
	}
	if _, err := twoNodeDocker(ctx, nil, env, append(args, fixture.image)...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		step, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if t.Failed() {
			logs := exec.CommandContext(step, "docker", "logs", "--tail", "200", node.container) // #nosec G204 -- this test's own container.
			output, _ := logs.CombinedOutput()
			t.Logf("node %d, synthetic data only:\n%s", node.index, output)
		}
		if _, err := twoNodeDocker(step, nil, nil, "rm", "--force", "--volumes", node.container); err != nil {
			t.Errorf("remove node %d: %v", node.index, err)
		}
	})
	if _, err := twoNodeDocker(ctx, bytes.NewReader(fixture.secrets), nil, "cp", "-", node.container+":/"); err != nil {
		t.Fatal(err)
	}
	if _, err := twoNodeDocker(ctx, nil, nil, "start", node.container); err != nil {
		t.Fatal(err)
	}
	return node
}

// startNode starts a node, waits for its /readyz and reads the node id it
// registered.
func (fixture *twoNodeFixture) startNode(ctx context.Context, t *testing.T, volumes []string, address string, index int) *twoNodeProcess {
	t.Helper()
	known, err := fixture.nodeIDs(ctx)
	if err != nil {
		t.Fatalf("read the node registry: %v", err)
	}
	node := fixture.launch(ctx, t, volumes, address, index)
	starting, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err := twoNodeAwait(starting, func() (bool, error) {
		running, err := twoNodeDocker(starting, nil, nil, "inspect", "--type", "container", "--format", "{{.State.Running}}", node.container)
		if err != nil {
			return false, err
		}
		if running != "true" {
			return false, errors.New("the node exited before it was ready")
		}
		return fixture.front.probe(starting, index), nil
	}); err != nil {
		t.Fatalf("node %d did not become ready: %v", index, err)
	}
	if err := twoNodeAwait(starting, func() (bool, error) {
		current, err := fixture.nodeIDs(starting)
		if err != nil {
			return false, err
		}
		current = slices.DeleteFunc(current, func(id uuid.UUID) bool { return slices.Contains(known, id) })
		if len(current) != 1 {
			return false, nil
		}
		node.id = current[0]
		return true, nil
	}); err != nil {
		t.Fatalf("node %d did not register itself: %v", index, err)
	}
	return node
}

// twoNodeAwait repeats check until it reports true, fails or ctx ends.
func twoNodeAwait(ctx context.Context, check func() (bool, error)) error {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		done, err := check()
		if err != nil || done {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (fixture *twoNodeFixture) nodeIDs(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := fixture.database.Query(ctx, `SELECT node_id FROM control_plane_nodes WHERE state='serving'`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// lease reads the live maintenance lease; it is empty when nobody holds one.
func (fixture *twoNodeFixture) lease(ctx context.Context) (twoNodeLease, error) {
	var lease twoNodeLease
	err := fixture.database.QueryRow(ctx, `SELECT holder_node_id, generation FROM control_plane_leases
 WHERE name='maintenance' AND holder_node_id IS NOT NULL AND expires_at > now()`).Scan(&lease.holder, &lease.generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return twoNodeLease{}, nil
	}
	return lease, err
}

func (fixture *twoNodeFixture) awaitLease(ctx context.Context, accept func(twoNodeLease) bool) (twoNodeLease, error) {
	var current twoNodeLease
	step, cancel := context.WithTimeout(ctx, twoNodeRecovery)
	defer cancel()
	err := twoNodeAwait(step, func() (bool, error) {
		var err error
		current, err = fixture.lease(step)
		return err == nil && current.holder != uuid.Nil && accept(current), err
	})
	return current, err
}

// seedScheduledWork leaves two things that only the holder of the maintenance
// lease tidies up: a node row nothing has refreshed for a day, and an MDM
// command past its expiry on a device that no longer polls.
func (fixture *twoNodeFixture) seedScheduledWork(ctx context.Context, like uuid.UUID, command string) (uuid.UUID, error) {
	var stale uuid.UUID
	if err := fixture.database.QueryRow(ctx, `INSERT INTO control_plane_nodes
 (node_id,host_label,release_version,schema_digest,config_fingerprint,dek_key_versions,state,started_at,last_seen_at)
 SELECT gen_random_uuid(),'two-node-stale',release_version,schema_digest,config_fingerprint,dek_key_versions,'serving',now()-interval '26 hours',now()-interval '25 hours'
 FROM control_plane_nodes WHERE node_id=$1 RETURNING node_id`, like).Scan(&stale); err != nil {
		return stale, fmt.Errorf("seed a stale node row: %w", err)
	}
	tag, err := fixture.database.Exec(ctx, `UPDATE mdm_commands c SET expires_at=now()-interval '1 minute'
 WHERE c.command_uuid=$1 AND EXISTS (SELECT 1 FROM mdm_enrolment_queue q WHERE q.command_id=c.id AND q.state IN ('queued','in_flight'))`, command)
	if err != nil {
		return stale, fmt.Errorf("make a command overdue: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return stale, errors.New("the command for the scheduled sweep was no longer waiting")
	}
	return stale, nil
}

func (fixture *twoNodeFixture) awaitScheduledWork(ctx context.Context, stale uuid.UUID, command string) error {
	return twoNodeAwait(ctx, func() (bool, error) {
		var done bool
		err := fixture.database.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM control_plane_nodes WHERE node_id=$1)
 AND EXISTS (SELECT 1 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
  WHERE c.command_uuid=$2 AND q.state='parked' AND q.park_reason='expired')`, stale, command).Scan(&done)
		return done, err
	})
}

// twoNodePackage is a release's package bytes: over a mebibyte, so a transfer
// is many reads, and different for each version.
func twoNodePackage(version string) []byte {
	return bytes.Repeat([]byte("synthetic package "+version+"\n"), 60_000)
}

// transferPackage assigns a new release to the journey's agent, uploads its
// package through one node and downloads it through the other.
func (fixture *twoNodeFixture) transferPackage(ctx context.Context, journey twoNodeJourney, version string, in, out int) error {
	manifest, err := fixture.seedRelease(ctx, journey.agent.device, version)
	if err != nil {
		return fmt.Errorf("seed the release: %w", err)
	}
	before := fixture.front.servedBy(journey.owner.flow)[in]
	if _, err := journey.owner.call(ctx, strconv.Itoa(in), http.MethodPut, "/api/v1/endpoint-update/packages/"+manifest, "application/octet-stream", twoNodePackage(version), http.StatusNoContent); err != nil {
		return err
	}
	if fixture.front.servedBy(journey.owner.flow)[in] != before+1 {
		return errors.New("the upload did not go through the named node")
	}
	return fixture.downloadPackage(ctx, journey.agent, version, out)
}

func (fixture *twoNodeFixture) downloadPackage(ctx context.Context, agent twoNodeAgent, version string, out int) error {
	var manifest string
	if err := fixture.database.QueryRow(ctx, `SELECT manifest_id::text FROM endpoint_update_release_manifests m
 JOIN endpoint_update_releases r ON r.id=m.release_id WHERE r.release_version=$1`, version).Scan(&manifest); err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.front.origin()+"/agent/v1/endpoint-update/packages/"+manifest, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+agent.token)
	flow := "package " + uuid.NewString()
	_, body, err := fixture.exchange(fixture.front.client(flow, strconv.Itoa(out)), request, http.StatusOK)
	if err != nil {
		return err
	}
	if served := fixture.front.servedBy(flow); served[out] != 1 || len(served) != 1 {
		return errors.New("the download did not come from the named node")
	}
	if !bytes.Equal(body, twoNodePackage(version)) {
		return errors.New("the downloaded package differs from the uploaded one")
	}
	return nil
}

// seedRelease records a release and assigns it to device. The manifest carries
// no real signature: signing is not under test, and no key is involved.
func (fixture *twoNodeFixture) seedRelease(ctx context.Context, device, version string) (string, error) {
	contents := twoNodePackage(version)
	digest := sha256.Sum256(contents)
	now := time.Now().UTC()
	manifest := endpointupdate.ManifestV1{
		SchemaID:                "urn:brewmdm:protocol:endpoint-update-manifest:v1",
		ProtocolVersion:         uint8(endpointupdate.EndpointUpdateV1ProtocolVersion),
		ManifestID:              uuid.NewString(),
		ProjectTrustRootID:      endpointupdate.ProjectReleaseTestTrustRootIDV1,
		PackageIdentifier:       "dev.brewmdm.agent",
		DeveloperTeamIdentifier: "BREWMDM001",
		ReleaseVersion:          version,
		PackageSizeBytes:        uint64(len(contents)),
		PackageSHA256:           base64.RawURLEncoding.EncodeToString(digest[:]),
		Compatibility: endpointupdate.CompatibilityV1{
			MinimumAgentVersion: "0.1.0", MaximumAgentVersion: "9.9.9", MinimumMacOSVersion: "13.0", MaximumMacOSVersion: "99.0",
		},
		Channel: endpointupdate.ChannelV1Stable, RolloutRing: endpointupdate.RolloutRingV1Canary,
		IssuedAt: uint64(now.Add(-time.Minute).Unix()), ExpiresAt: uint64(now.Add(time.Hour).Unix()), // #nosec G115 -- fixed contemporary test time.
		Signature: base64.RawURLEncoding.EncodeToString(make([]byte, endpointupdate.EndpointUpdateV1SignatureBytes)),
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return "", err
	}
	encoded, err := endpointupdate.ManifestDigestV1(manifest)
	if err != nil {
		return "", err
	}
	manifestDigest, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	_, err = fixture.database.Exec(ctx, `WITH release AS (
 INSERT INTO endpoint_update_releases (id,release_version,endpoint_update_variant,created_by_user_id,created_at)
 SELECT gen_random_uuid(),$1::text,'test',id,clock_timestamp() FROM users WHERE state='active' AND EXISTS (SELECT FROM access_assignments WHERE user_id=users.id AND role='owner') RETURNING id
), manifest AS (
 INSERT INTO endpoint_update_release_manifests (release_id,ring,endpoint_update_variant,manifest_id,manifest_digest,signed_manifest,verified_at)
 SELECT id,'canary','test',$2::uuid,$3::bytea,$4::bytea,clock_timestamp() FROM release RETURNING release_id,manifest_id
)
INSERT INTO endpoint_update_assignments (release_id,device_id,ring,manifest_id,endpoint_update_variant,state,assigned_at,updated_at)
SELECT release_id,$5::uuid,'canary',manifest_id,'test','assigned',clock_timestamp(),clock_timestamp() FROM manifest`,
		version, manifest.ManifestID, manifestDigest, raw, device)
	return manifest.ManifestID, err
}
