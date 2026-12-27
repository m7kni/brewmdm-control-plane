package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	operationtransport "github.com/m7kni/brewmdm-control-plane/internal/transport"
)

// Control plane node registry (#4336, #4362). Each brewmdmd process records
// itself as a node, heartbeats on the database clock and removes its row on a
// clean stop. One node behaves as it always has: it never waits on stop.

// nodeStepTimeout bounds each registry write made around listening and
// stopping, so a database that does not answer cannot hold up either.
const nodeStepTimeout = 5 * time.Second

// newNodeRegistry builds this process's registry entry. The node id is the id
// telemetry already minted for the process, so a console row and a trace
// share it.
func newNodeRegistry(process config.Config, pool *pgxpool.Pool, nodeID uuid.UUID, logger *slog.Logger) (*nodes.Registry, error) {
	source, err := dbschema.Source()
	if err != nil {
		return nil, err
	}
	hostname, err := os.Hostname()
	if err != nil {
		hostname = ""
	}
	return nodes.NewRegistry(pool, nodes.Identity{
		NodeID:            nodeID,
		HostLabel:         nodes.HostLabel(hostname),
		ReleaseVersion:    process.ReleaseVersion,
		SchemaDigest:      source.HexDigest(),
		ConfigFingerprint: nodeConfigFingerprint(process),
		DEKKeyVersions:    nodeKeyVersions(process),
	}, logger)
}

// nodeKeyVersions lists the wrapping-key versions this node started with,
// current first. Versions are not secret; the material is cleared unread.
func nodeKeyVersions(process config.Config) []uint32 {
	versions := []uint32{process.DEKWrappingKeyVersion}
	if previous, material, ok := process.PreviousDEKWrappingKey(); ok {
		clear(material)
		versions = append(versions, previous)
	}
	return versions
}

// nodeConfigFingerprint hashes the start-up settings every node of one
// deployment must share: origins, secret references and key versions. It reads
// no secret material, no database address and nothing that names the host, and
// only the hash leaves this function.
func nodeConfigFingerprint(process config.Config) [sha256.Size]byte {
	// Each entry is written as "<length>:<name><length>:<value>", so no value
	// can read as part of its neighbour.
	var canonical []byte
	add := func(name, value string) {
		canonical = strconv.AppendInt(canonical, int64(len(name)), 10)
		canonical = append(canonical, ':')
		canonical = append(canonical, name...)
		canonical = strconv.AppendInt(canonical, int64(len(value)), 10)
		canonical = append(canonical, ':')
		canonical = append(canonical, value...)
	}
	number := func(name string, value uint64) { add(name, strconv.FormatUint(value, 10)) }
	add("public-origin", process.PublicOrigin)
	add("webauthn-rp-id", process.WebAuthnRPID)
	add("environment", string(process.Environment))
	add("development-authentication", strconv.FormatBool(process.DevAuthEnabled))
	for index, version := range nodeKeyVersions(process) {
		number("dek-wrapping-key-version-"+strconv.Itoa(index), uint64(version))
	}
	add("oidc-client-secret-reference", process.OIDCClientSecretReference)
	add("oidc-client-secret-version-locator", process.OIDCClientSecretVersionLocator)
	add("oidc-attempt-key-reference", process.OIDCAttemptKeyReference)
	number("preauthorised-enrolment-lookup-key-version", uint64(process.PreauthorizedEnrollmentLookupKeyVersion))
	number("preauthorised-enrolment-previous-lookup-key-version", uint64(process.PreauthorizedEnrollmentPreviousLookupKeyVersion))
	add("sbom-attestation-source-id", process.SBOMAttestationSourceID)
	add("sbom-attestation-wrapping-key-reference", process.SBOMAttestationWrappingKeyReference)
	add("mdm-asset-key-reference", process.MDMAssetKeyReference)
	add("advisory-osv-base-url", process.Advisory.OSVBaseURL)
	add("advisory-nvd-base-url", process.Advisory.NVDBaseURL)
	add("advisory-epss-base-url", process.Advisory.EPSSBaseURL)
	add("advisory-kev-base-url", process.Advisory.KEVBaseURL)
	add("mdm-configured", strconv.FormatBool(process.MDM != nil))
	if process.MDM != nil {
		add("mdm-asset-origin", process.MDM.AssetOrigin)
		add("mdm-device-origin", process.MDM.DeviceOrigin)
		add("mdm-signing-bearer-reference", process.MDM.SigningBearerReference)
		add("mdm-scep-ca-secret-reference", process.MDM.SCEPCASecretReference)
		add("mdm-scep-ca-secret-version", process.MDM.SCEPCASecretVersion)
	}
	return sha256.Sum256(canonical)
}

// configuredConnections is the pool size each database role of this node may
// reach. The migration pool is open only while the node starts.
type configuredConnections struct {
	application, receiptMaintenance, migration int32
}

func (connections configuredConnections) total() int64 {
	return int64(connections.application) + int64(connections.receiptMaintenance) + int64(connections.migration)
}

func nodeConfiguredConnections(process config.Config) configuredConnections {
	return configuredConnections{
		application:        configuredPoolSize(process.DatabaseURL, obs.DatabaseApplication),
		receiptMaintenance: configuredPoolSize(process.ReceiptMaintenanceDatabaseURL, obs.DatabaseReceiptMaintenance),
		migration:          configuredPoolSize(process.MigrationDatabaseURL, obs.DatabaseMigration),
	}
}

// logConfiguredConnections tells the operator, once at start, how many
// database connections this node may hold. Multiplied by the nodes that can
// run at once, it must stay under the database's connection limit.
func logConfiguredConnections(ctx context.Context, process config.Config, logger *slog.Logger) {
	connections := nodeConfiguredConnections(process)
	logger.InfoContext(ctx, "database connections configured for this control plane node; the migration pool is open only at start",
		"db.pool.application.max", int64(connections.application),
		"db.pool.receipt_maintenance.max", int64(connections.receiptMaintenance),
		"db.pool.migration.max", int64(connections.migration),
		"db.connections.total", connections.total())
}

type nodeServing interface {
	MarkServing(context.Context) error
}

// listeningNodeServer marks the node serving once its listener is bound and
// before the first request is accepted. A node that cannot record that it
// serves would never report ready, so it stops instead.
type listeningNodeServer struct {
	server *http.Server
	node   nodeServing
}

func (listening listeningNodeServer) ListenAndServe() error {
	address := listening.server.Addr
	if address == "" {
		address = ":http"
	}
	var configuration net.ListenConfig
	listener, err := configuration.Listen(context.Background(), "tcp", address)
	if err != nil {
		return err
	}
	mark, cancel := context.WithTimeout(context.Background(), nodeStepTimeout)
	err = listening.node.MarkServing(mark)
	cancel()
	if err != nil {
		_ = listener.Close()
		return errors.New("control plane node could not record that it is serving")
	}
	if err := obs.RegisterServingDeliveryDeferrals(); err != nil {
		_ = listener.Close()
		return errors.New("control plane delivery deferral metrics could not start")
	}
	// Shutdown waits for requests in flight. A held agent poll can outlast the
	// time a host gives a stopping process, so it is told to answer at once.
	stopping, stop := context.WithCancel(context.Background())
	listening.server.RegisterOnShutdown(stop)
	base := listening.server.BaseContext
	listening.server.BaseContext = func(bound net.Listener) context.Context {
		parent := context.Background()
		if base != nil {
			parent = base(bound)
		}
		return operationtransport.WithServerStopping(parent, stopping)
	}
	return listening.server.Serve(listener)
}

func (listening listeningNodeServer) Shutdown(ctx context.Context) error {
	return listening.server.Shutdown(ctx)
}

type nodeDrain interface {
	BeginDrain(context.Context, nodes.DrainReason) error
	OtherLiveServing(context.Context) (bool, error)
	SuccessorServing() <-chan struct{}
	RecordHandover(context.Context, nodes.DrainReason)
}

// errNodeSuperseded is why the serving context ended when a newer release took
// over. supersededStop turns it into the process's failure.
var errNodeSuperseded = errors.New("control plane node was superseded")

// supersededStop is the fixed failure of a node that handed over to a newer
// release, and nil for every other end of the serving context. The process
// exits non-zero so that its supervisor replaces it; the old image cannot
// start again once the database has moved.
func supersededStop(serving context.Context) error {
	if !errors.Is(context.Cause(serving), errNodeSuperseded) {
		return nil
	}
	return closedStartupFailure(obs.StepSupervision, obs.CauseSupervisionSuperseded, "a newer release is serving this deployment; this node has stopped", nil)
}

// drainBeforeStop returns the context the serving stack runs under, and fails
// the node's readiness at once when it has to stop.
//
// When ctx ends (the process was told to stop) and another node is live and
// serving, it keeps answering requests for the drain window so the load
// balancer can stop routing to it; the returned context ends after that. With
// no other node, or when the registry cannot say, the context ends at once, so
// one node stops as fast as it did before.
//
// A newer release that migrated the database gets two seconds of overlap
// before the same drain window. The returned context then ends with
// errNodeSuperseded as its cause. Whichever comes first decides.
func drainBeforeStop(ctx context.Context, node nodeDrain, window func(context.Context) time.Duration, logger *slog.Logger) (context.Context, context.CancelFunc) {
	serving, stop := context.WithCancelCause(context.WithoutCancel(ctx))
	go func() {
		reason := nodes.DrainShutdown
		select {
		case <-serving.Done():
			return
		case <-ctx.Done():
		case <-node.SuccessorServing():
			// The schema fence has already stopped scheduled work. Keep
			// answering readiness across a full one-second proxy poll
			// plus one second for the check to finish. A process stop
			// still starts the ordinary shutdown immediately.
			select {
			case <-serving.Done():
				return
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
			if ctx.Err() == nil {
				reason = nodes.DrainSuperseded
			}
		}
		var cause error
		if reason == nodes.DrainSuperseded {
			cause = errNodeSuperseded
		}
		defer stop(cause)
		step, cancel := context.WithTimeout(serving, nodeStepTimeout)
		defer cancel()
		if err := node.BeginDrain(step, reason); err != nil {
			logger.WarnContext(serving, "control plane node could not record that it is draining", "error.type", "unavailable")
		}
		if reason == nodes.DrainShutdown {
			other, err := node.OtherLiveServing(step)
			if err != nil || !other {
				return
			}
		}
		wait := window(step)
		if wait <= 0 && reason == nodes.DrainShutdown {
			return
		}
		node.RecordHandover(serving, reason)
		logger.InfoContext(serving, "control plane node is draining before it stops", "drain.reason", string(reason), "drain.seconds", int64(wait/time.Second))
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-serving.Done():
		}
	}()
	return serving, func() { stop(nil) }
}

// shutdownDrainWindow reads the Owner's drain window when a stop begins. A
// read that fails uses the shipped default.
func shutdownDrainWindow(settings runtimesettings.Source) func(context.Context) time.Duration {
	return func(ctx context.Context) time.Duration {
		return time.Duration(runtimesettings.SystemShutdownDrainSeconds.GetOrDefault(ctx, settings)) * time.Second
	}
}

type nodeDeregistration interface {
	Deregister(context.Context) error
}

// deregisterNode removes the node's row on a clean stop. A row it cannot
// remove stops being live 30 seconds after the last heartbeat on its own.
func deregisterNode(node nodeDeregistration, logger *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), nodeStepTimeout)
	defer cancel()
	if err := node.Deregister(ctx); err != nil {
		logger.WarnContext(ctx, "control plane node could not remove its registry row", "error.type", "unavailable")
	}
}
