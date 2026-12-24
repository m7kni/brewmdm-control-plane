package posture

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// This file is compiled only into this directory's test binary. It lets the
// external posture_test package drive a consumer of the posture service (the
// benchmark report) with this package's own database, session, device and
// cohort fixtures, so that consumer is proved on the same fixtures as the
// service, not on a copy.

// Harness is the posture integration harness.
type Harness = postureHarness

// StartHarness starts a database with the full schema and a posture service.
func StartHarness(t *testing.T) Harness { return startPosture(t) }

// Fleet is the first and largest page of the fleet read.
func (service *Service) Fleet(ctx context.Context, session auth.Session) (FleetView, error) {
	return service.FleetPage(ctx, session, FleetQuery{})
}

// Service is the harness's posture service.
func (p postureHarness) Service() *Service { return p.service }

// Owner is a signed-in Owner session, as exception grants require.
func (p postureHarness) Owner() auth.Session { return p.owner }

// Operator is a live session that is not an Owner's.
func (p postureHarness) Operator() auth.Session { return p.reader }

// Browser is a signed-in session of the role.
func (p postureHarness) Browser(role string) auth.Session { return p.session(role) }

// Unsigned is a session of the role that no provider sign-in proved.
func (p postureHarness) Unsigned(role string) auth.Session { return p.unsignedSession(role) }

// Pool is the application pool the service uses.
func (p postureHarness) Pool() *pgxpool.Pool { return p.h.ApplicationPool() }

// Count reads one count on the migration pool.
func (p postureHarness) Count(query string, args ...any) int { return p.count(query, args...) }

// Verdict is the device's verdict in the fleet read.
func (p postureHarness) Verdict(enrolment uuid.UUID) Verdict { return p.verdict(enrolment) }

// Mac seeds a device-channel Mac with a fresh authenticated OS observation,
// SecurityInfo facts observed factAge ago and a last check-in lastSeen ago.
func (p postureHarness) Mac(lastSeen, factAge time.Duration, facts map[string]string) uuid.UUID {
	id := p.device(deviceSeed{platform: "macos", family: "Mac", lastSeen: lastSeen, factAge: factAge, facts: facts})
	p.exec(`INSERT INTO mdm_device_os_observations(device_channel_id, os_version, observed_at, authentication_generation, source_kind, source_id)
 SELECT device.device_channel_id, device.os_version, clock_timestamp(), device.authentication_generation, 'authenticate', device.authentication_generation
 FROM mdm_devices device JOIN mdm_enrolments enrolment USING (device_channel_id) WHERE enrolment.id = $1`, id)
	return id
}

// UnprovenProjection seeds a declarative status projection that cannot be read.
func (p postureHarness) UnprovenProjection(enrolment uuid.UUID) { p.unprovenProjection(enrolment) }

// Group seeds a static device group; its current revision is the last one.
func (p postureHarness) Group(name string, revisions ...[]uuid.UUID) uuid.UUID {
	return p.group(name, revisions...)
}

// Revise appends a revision with these agentless members and makes it current.
func (p postureHarness) Revise(group uuid.UUID, enrolments ...uuid.UUID) int64 {
	return p.revise(group, enrolments, nil)
}

// CorrelatedEndpoint seeds a Mac agent endpoint and its link to this enrolment.
func (p postureHarness) CorrelatedEndpoint(enrolment uuid.UUID, status string) uuid.UUID {
	return p.endpoint(enrolment, status)
}

// Correlate seeds another link for the endpoint on the named enrolment.
func (p postureHarness) Correlate(enrolment, endpoint uuid.UUID, status string) {
	p.correlate(enrolment, endpoint, status)
}

// Exec runs one statement on the migration pool.
func (p postureHarness) Exec(query string, args ...any) { p.exec(query, args...) }

// GoodMacFacts are SecurityInfo facts that satisfy the macOS rules, with
// FileVault set to fileVault.
func GoodMacFacts(fileVault string) map[string]string { return goodMacFacts(fileVault) }
