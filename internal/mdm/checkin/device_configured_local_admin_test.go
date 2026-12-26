package checkin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/micromdm/plist"
)

// failingAfter runs the real AccountConfiguration hook, then fails, so the
// activating TokenUpdate transaction rolls back after the hook has written.
type failingAfter struct {
	inner AccountConfigurationQueuer
	ran   bool
}

var errAfterHook = errors.New("synthetic failure after the AccountConfiguration hook")

func (f *failingAfter) PrepareAccountConfiguration(ctx context.Context, deviceChannel string) (func(context.Context, pgx.Tx, uuid.UUID) (bool, error), error) {
	hook, err := f.inner.PrepareAccountConfiguration(ctx, deviceChannel)
	if err != nil || hook == nil {
		return nil, err
	}
	return func(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (bool, error) {
		queued, err := hook(ctx, tx, enrolment)
		if err != nil {
			return false, err
		}
		f.ran = queued
		return false, errAfterHook
	}, nil
}

func setupQueue(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) []string {
	t.Helper()
	rows, err := graph.f.h.MigrationPool().Query(ctx, `SELECT c.request_type FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_enrolments e ON e.id=q.enrolment_id
WHERE e.device_channel_id=$1 AND c.request_type IN ('AccountConfiguration','DeviceConfigured') ORDER BY q.queue_position`, graph.f.channel)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var requestType string
		if err = rows.Scan(&requestType); err != nil {
			t.Fatal(err)
		}
		out = append(out, requestType)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// seedLocalAdminGraph is an owned ADE graph after Authenticate whose
// intended profile carries a managed administrator policy.
func seedLocalAdminGraph(ctx context.Context, t *testing.T) (*ownedCheckinGraph, *localadmin.Service) {
	t.Helper()
	graph := newOwnedCheckinGraph(t)
	seedOwnedIssuedADE(t, graph)
	seedLocalAdminPolicy(ctx, t, graph)
	requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
	return graph, localadmin.NewService(graph.f.pool, graph.f.manager, audit.NewPostgresAppender())
}

// seedLocalAdminPolicy gives the owned profile a managed administrator policy.
func seedLocalAdminPolicy(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) {
	t.Helper()
	owner := uuid.New()
	if _, err := rolefixture.Create(ctx, graph.f.h.MigrationPool(), rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := graph.f.h.MigrationPool().Exec(ctx, `INSERT INTO mdm_ade_local_admin_policies(server_id,profile_uuid,admin_short_name,admin_full_name,admin_hidden,primary_account,rotation_interval_days,revision,updated_by,updated_at)
VALUES('owned-server','owned-profile','fleetadmin',NULL,true,'standard',30,1,$1,clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
}

// BMC-0206.06 with BMC-0133.09: the activating TokenUpdate of an ADE Mac
// awaiting configuration, under a profile with a managed administrator
// policy, queues AccountConfiguration and then DeviceConfigured in the same
// transaction, so the Mac receives the account while still in Setup Assistant
// and only then is released.
func TestADEAwaitingConfigurationQueuesAccountConfigurationBeforeDeviceConfigured(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, service := seedLocalAdminGraph(ctx, t)
	graph.service.WithAccountConfiguration(service)
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting"), true), 200)
	if got := setupQueue(ctx, t, graph); len(got) != 2 || got[0] != "AccountConfiguration" || got[1] != "DeviceConfigured" {
		t.Fatalf("setup queue %v, want [AccountConfiguration DeviceConfigured]", got)
	}
	requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting-replay"), true), 200)
	if got := setupQueue(ctx, t, graph); len(got) != 2 {
		t.Fatalf("a replayed TokenUpdate changed the setup queue: %v", got)
	}
	var enrolment uuid.UUID
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL`, graph.f.channel).Scan(&enrolment); err != nil {
		t.Fatal(err)
	}
	// The fixture's check-in pool has one connection on purpose (the check-in
	// must never need a second one inside its transaction). Delivery opens the
	// sealed password through its own pool, as the runtime's connect queue does.
	deliveryPool := graph.f.h.ApplicationPool()
	var instance string
	if err := deliveryPool.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping := sha256.Sum256([]byte("ephemeral synthetic escrow fixture wrapping"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(deliveryPool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	delivery := localadmin.NewService(deliveryPool, manager, audit.NewPostgresAppender())
	queue := mdmcommand.NewPostgresQueue(deliveryPool).WithSecretMaterialiser(mdmcommand.SecretMaterialiserRoute{ByRequest: map[string]mdmcommand.SecretMaterialiser{"AccountConfiguration": delivery, "SetAutoAdminPassword": delivery}})
	deliver := func(result mdmcommand.Result) (string, string) {
		t.Helper()
		reply, err := queue.ReportAndNext(ctx, enrolment, result)
		if err != nil {
			t.Fatal(err)
		}
		var d struct {
			CommandUUID string
			Command     struct{ RequestType string }
		}
		if err = plist.Unmarshal(reply.Body, &d); err != nil {
			t.Fatal(err)
		}
		return d.Command.RequestType, d.CommandUUID
	}
	// The activating TokenUpdate queues DeviceInformation (BMC-0502) first,
	// then AccountConfiguration, then DeviceConfigured. DeviceConfigured comes
	// last because it lets Setup Assistant finish, after the account exists.
	first, informationUUID := deliver(mdmcommand.Result{Status: "Idle"})
	if first != "DeviceInformation" {
		t.Fatalf("first delivered %q, want DeviceInformation", first)
	}
	informationRaw, _ := plist.Marshal(map[string]any{"CommandUUID": informationUUID, "Status": "Acknowledged"})
	second, commandUUID := deliver(mdmcommand.Result{CommandUUID: informationUUID, Status: "Acknowledged", Raw: informationRaw})
	if second != "AccountConfiguration" {
		t.Fatalf("second delivered %q, want AccountConfiguration", second)
	}
	raw, _ := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": "Acknowledged"})
	if third, _ := deliver(mdmcommand.Result{CommandUUID: commandUUID, Status: "Acknowledged", Raw: raw}); third != "DeviceConfigured" {
		t.Fatalf("third delivered %q, want DeviceConfigured", third)
	}
}

// The hook writes inside the TokenUpdate transaction: when that transaction
// rolls back after the hook ran, no custody, command or audit row survives.
// (The check-in answers a service failure with a zero-byte 200 by design.)
func TestRolledBackTokenUpdateLeavesNoAccountConfiguration(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, service := seedLocalAdminGraph(ctx, t)
	called := &failingAfter{inner: service}
	graph.service.WithAccountConfiguration(called)
	if reply := runSignedCheckin(ctx, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "rolled-back"), true)); reply.err != nil {
		t.Fatal(reply.err)
	}
	if !called.ran {
		t.Fatal("the activating TokenUpdate never ran the AccountConfiguration hook")
	}
	var leftovers int
	if err := graph.f.h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_ade_local_admin_custody c JOIN mdm_enrolments e ON e.id=c.enrolment_id WHERE e.device_channel_id=$1)
 +(SELECT count(*) FROM mdm_commands WHERE request_type IN ('AccountConfiguration','DeviceConfigured'))
 +(SELECT count(*) FROM audit_events WHERE event_type LIKE 'mdm.local-admin.%')`, graph.f.channel).Scan(&leftovers); err != nil || leftovers != 0 {
		t.Fatalf("a rolled-back TokenUpdate left %d rows (%v)", leftovers, err)
	}
}

// countingCustody counts every seal, so a test can prove none happened.
type countingCustody struct {
	inner mdmboundary.EscrowCustody
	seals atomic.Int32
}

func (c *countingCustody) SealEndpointSecret(ctx context.Context, record string, plaintext []byte) (brewcrypto.SealedEndpointSecret, error) {
	c.seals.Add(1)
	return c.inner.SealEndpointSecret(ctx, record, plaintext)
}

func (c *countingCustody) OpenEndpointSecret(ctx context.Context, record string, sealed brewcrypto.SealedEndpointSecret) ([]byte, error) {
	return c.inner.OpenEndpointSecret(ctx, record, sealed)
}

// A password is sealed only when a creation can happen: a macOS ADE Mac whose
// profile holds a policy, with no creation yet in this generation and no
// DeviceConfigured on its way. Every other awaiting TokenUpdate (an iOS
// device or profile, a Mac without a policy, a Mac already released or
// already given its account) never reaches the sealer, so a custody outage
// cannot fail its Setup Assistant, and its DeviceConfigured is still queued.
func TestAccountConfigurationSealsOnlyWhenACreationCanHappen(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		policy bool
		before func(context.Context, *testing.T, *ownedCheckinGraph)
		second func(context.Context, *testing.T, *ownedCheckinGraph)
		seals  int32
		queue  []string
	}{
		{name: "mac without a policy", seals: 0, queue: []string{"DeviceConfigured"}},
		{name: "ios device", policy: true, before: func(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) {
			t.Helper()
			if _, err := graph.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform='ios', model_family='iPhone' WHERE device_channel_id=$1`, graph.f.channel); err != nil {
				t.Fatal(err)
			}
		}, seals: 0, queue: []string{"DeviceConfigured"}},
		{name: "ios profile", policy: true, before: func(ctx context.Context, t *testing.T, graph *ownedCheckinGraph) {
			t.Helper()
			if _, err := graph.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_ade_profiles SET platform='ios' WHERE server_id='owned-server' AND profile_uuid='owned-profile'`); err != nil {
				t.Fatal(err)
			}
		}, seals: 0, queue: []string{"DeviceConfigured"}},
		{name: "mac with a policy", policy: true, seals: 1, queue: []string{"AccountConfiguration", "DeviceConfigured"}},
		{name: "mac with a policy, awaiting again", policy: true, second: func(context.Context, *testing.T, *ownedCheckinGraph) {}, seals: 1, queue: []string{"AccountConfiguration", "DeviceConfigured"}},
		{name: "policy saved after the release was queued", second: seedLocalAdminPolicy, seals: 0, queue: []string{"DeviceConfigured"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			graph := newOwnedCheckinGraph(t)
			seedOwnedIssuedADE(t, graph)
			if tc.policy {
				seedLocalAdminPolicy(ctx, t, graph)
			}
			requireSignedStatus(ctx, t, graph.transport, map[string]any{"MessageType": "Authenticate", "UDID": graph.f.channel}, 200)
			if tc.before != nil {
				tc.before(ctx, t, graph)
			}
			counter := &countingCustody{inner: graph.f.manager}
			graph.service.WithAccountConfiguration(localadmin.NewService(graph.f.pool, counter, audit.NewPostgresAppender()))
			requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting"), true), 200)
			if tc.second != nil {
				tc.second(ctx, t, graph)
				requireSignedStatus(ctx, t, graph.transport, awaitingToken(t, raceToken(t, graph.f.channel, "awaiting-again"), true), 200)
			}
			if got := counter.seals.Load(); got != tc.seals {
				t.Fatalf("sealed %d passwords, want %d", got, tc.seals)
			}
			if got := setupQueue(ctx, t, graph); !slices.Equal(got, tc.queue) {
				t.Fatalf("setup queue %v, want %v", got, tc.queue)
			}
		})
	}
}
