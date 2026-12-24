package cohort

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"strconv"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// Reading targets in sets must give each target what reading it alone gives.
// The fleet holds correlated and agentless Macs, desired state from an earlier
// publication, device, group and FileVault claims and every workload kind.
func TestCohortCaptureReadsTheSameInSetsAsAlone(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	service, h, owner, request, enrolments := captureFleet(t, &statementTally{}, 3, 1)
	contentionGroupClaim(t, service, owner)
	contentionFileVaultClaim(t, service, owner, enrolments[0])
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Publish(ctx, owner, preview.ID, "Held targets accepted for the comparison."); err != nil {
		t.Fatal(err)
	}
	agents := map[uuid.UUID]*uuid.UUID{}
	for _, enrolment := range enrolments[:3] {
		agent := enrolmentEndpoint(t, h, enrolment)
		agents[enrolment] = &agent
	}
	if err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		sets, err := service.capture(ctx, tx, request, now)
		if err != nil {
			return err
		}
		service.readAhead = 1
		alone, err := service.capture(ctx, tx, request, now)
		service.readAhead = captureReadAhead
		if err != nil {
			return err
		}
		if len(sets.Devices) != len(enrolments) || len(sets.Reservations) == 0 {
			t.Errorf("the capture did not cover the fleet: %d devices, %d reservations", len(sets.Devices), len(sets.Reservations))
		}
		if !bytes.Equal(mustJSON(sets), mustJSON(alone)) {
			t.Errorf("captures differ\nsets:  %s\nalone: %s", mustJSON(sets), mustJSON(alone))
		}

		// Each set reader against the reader for one target.
		var group uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT group_id FROM mdm_layer_assignments WHERE selector_kind='group'`).Scan(&group); err != nil {
			return err
		}
		routes, err := service.materializer.ProfileRouting.PreviewLayerRouteInputsManyTx(ctx, tx, enrolments)
		if err != nil {
			return err
		}
		targets, err := validationtarget.ReadMany(ctx, tx, enrolments)
		if err != nil {
			return err
		}
		roles, err := readProfileRoles(ctx, tx, enrolments)
		if err != nil {
			return err
		}
		documents := map[uuid.UUID]statusfacts.DeviceFacts{}
		if err := statusfacts.VisitEnrolmentsWithAvailability(ctx, tx, enrolments, func(id uuid.UUID, document statusfacts.DeviceFacts, available bool) error {
			if available {
				documents[id] = document
			}
			return nil
		}); err != nil {
			return err
		}
		reads := service.newCaptureReads([]captureTarget{{id: enrolments[0]}, {id: enrolments[1]}, {id: enrolments[2]}, {id: enrolments[3]}}, nil, []uuid.UUID{group})
		for _, enrolment := range enrolments {
			route, found, err := service.materializer.ProfileRouting.PreviewLayerRouteInputsTx(ctx, tx, enrolment)
			if err != nil {
				return err
			}
			if many, ok := routes[enrolment]; ok != found || !reflect.DeepEqual(many, route) {
				t.Errorf("route inputs differ: %+v, %+v", many, route)
			}
			role, generation, err := ReadCurrentProfileRoleTx(ctx, tx, enrolment)
			if err != nil {
				return err
			}
			if many := roles[enrolment]; !role.Current || generation == "" || !reflect.DeepEqual(many, profileRoleTarget{role: role, generation: generation}) {
				t.Errorf("profile roles differ: %+v, %+v (%s)", many, role, generation)
			}
			target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
			if err != nil {
				return err
			}
			if !reflect.DeepEqual(targets[enrolment], target) {
				t.Errorf("validation targets differ: %+v, %+v", targets[enrolment], target)
			}
			document, available, err := statusfacts.ReadEnrolmentWithAvailability(ctx, tx, enrolment)
			if err != nil {
				return err
			}
			if many, ok := documents[enrolment]; ok != available || available && !reflect.DeepEqual(many, document) {
				t.Errorf("status facts differ: %+v, %+v", many, document)
			}
			fresh := []uuid.UUID{}
			if agents[enrolment] != nil {
				fresh = append(fresh, group)
			}
			entries, status, err := layercompose.CohortEntriesTx(ctx, tx, enrolment, agents[enrolment], fresh, service.limits.Rules, service.limits.ResponseBytes)
			if err != nil {
				return err
			}
			var device Device
			if err := service.layerEntries(ctx, tx, reads, &device, enrolment, fresh); err != nil {
				return err
			}
			if len(entries) == 0 || status != device.BaseLayerStatus || !reflect.DeepEqual(entries, device.BaseLayers) {
				t.Errorf("layer entries differ: %q %+v, %q %+v", device.BaseLayerStatus, device.BaseLayers, status, entries)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Static groups are read together, so naming more of them adds no statement.
func TestCohortStaticGroupsAreReadTogether(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fixture, h, owner, _, enrolment := publicationFixture(t)
	agent := enrolmentEndpoint(t, h, enrolment)
	tally := &statementTally{}
	config := h.ApplicationPool().Config()
	config.ConnConfig.Tracer = tally
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	// Only the first group holds the target.
	ids := []string{}
	for i := range 4 {
		var members []uuid.UUID
		if i == 0 {
			members = []uuid.UUID{agent}
		}
		ids = append(ids, staticGroup(t, fixture.pool, owner, "Static group "+strconv.Itoa(i), members))
	}
	read := func(include []string) (map[string]Membership, int) {
		t.Helper()
		device := Device{Groups: map[string]Membership{}}
		if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			until := now
			tally.take()
			return service.groupMemberships(ctx, tx, &device, enrolment, &agent, []Body{{Proposal: Proposal{Workload: Workload{IncludeGroups: include}}}}, now, map[string]cachedGroup{}, &until)
		}); err != nil {
			t.Fatal(err)
		}
		// The commit is the same statement in every read.
		return device.Groups, tallyTotal(tally.take())
	}
	one, few := read(ids[:1])
	all, many := read(ids)
	if few == 0 || many != few {
		t.Errorf("four groups took %d statements, one took %d", many, few)
	}
	if one[ids[0]].Verdict != groups.VerdictTrue || !reflect.DeepEqual(one[ids[0]], all[ids[0]]) {
		t.Errorf("the target's own group read %+v alone and %+v together", one[ids[0]], all[ids[0]])
	}
	for _, id := range ids[1:] {
		if membership, ok := all[id]; !ok || membership.Verdict != groups.VerdictFalse || membership.Revision != "1" {
			t.Errorf("a group without the target read %+v", membership)
		}
	}
	// A group that does not exist gives no verdict.
	missing := uuid.NewString()
	if unknown, _ := read([]string{ids[0], missing}); len(unknown) != 1 || unknown[ids[0]].Verdict != groups.VerdictTrue {
		t.Errorf("a missing group changed the verdicts: %+v", unknown)
	}
}

func staticGroup(t *testing.T, pool *pgxpool.Pool, owner auth.Session, name string, members []uuid.UUID) string {
	t.Helper()
	ctx := t.Context()
	id, digest := uuid.New(), sha256.Sum256([]byte(name))
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		for _, statement := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,clock_timestamp(),clock_timestamp())`, []any{id, name, owner.UserID}},
			{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, []any{id, name, digest[:], owner.UserID}},
			{`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) SELECT $1::uuid,1,unnest($2::uuid[])`, []any{id, members}},
			{`UPDATE device_groups SET current_revision=1 WHERE id=$1`, []any{id}},
		} {
			if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return id.String()
}
