package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderead"
)

// adeStatementTally counts the statements a pool sends. A batched statement
// counts as one, so moving a loop into a batch does not hide it.
type adeStatementTally struct {
	mu     sync.Mutex
	counts map[string]int
}

func (l *adeStatementTally) add(sql string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	l.counts[strings.Join(strings.Fields(sql), " ")]++
}

func (l *adeStatementTally) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	l.add(data.SQL)
	return ctx
}
func (*adeStatementTally) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (*adeStatementTally) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}
func (l *adeStatementTally) TraceBatchQuery(_ context.Context, _ *pgx.Conn, data pgx.TraceBatchQueryData) {
	l.add(data.SQL)
}
func (*adeStatementTally) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

// take returns the counts since the last take.
func (l *adeStatementTally) take() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	counts := l.counts
	l.counts = nil
	return counts
}

// What a page or a filter asks the database must not grow with its devices, and
// reading them together must give each device exactly its own evidence.
func TestADEListStatementsDoNotGrowWithTheDevices(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	few := []string{"FEW-1", "FEW-2"}
	many := []string{"MANY-1", "MANY-2", "MANY-3", "MANY-4", "MANY-5", "MANY-6"}
	clash := []string{"CLASH-1", "CLASH-2"}
	f.register(slices.Concat(few, many, clash)...)

	// The enrolled devices sort last, so a filter for them passes the others first.
	type active struct{ enrolment, endpoint string }
	enrolled := map[string]active{}
	for _, serial := range []string{"FEW-2", "MANY-5", "MANY-6"} {
		channel := "private-" + serial
		enrolment, _ := f.lineage(serial, channel, "active")
		f.lineage(serial, channel, "reserved")
		endpoint := f.reverseEndpoint(strings.ToLower(serial), "Macmini9,1", "macOS", "27")
		enrolled[serial] = active{enrolment.String(), endpoint.String()}
		f.exec(`INSERT INTO mdm_ade_device_refusals(server_id,serial_number,stage,cause,refused_at) VALUES('read-server',$1,'authenticate','bridge-candidates-changed',clock_timestamp())`, serial)
		// The newest of two sign-in attempts is the one to show.
		for age, reason := range []string{"user-unknown", "provider-cancelled"} {
			f.exec(`INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,state,failure_reason,started_at,expires_at,failed_at)
 SELECT $1,'read-server',$2,$3,'profile',$4,'failed',$5,began,began+interval '5 minutes',began+interval '1 second' FROM (SELECT clock_timestamp()-make_interval(hours=>$6) AS began) attempt`,
				uuid.New(), serial, channel, bytes.Repeat([]byte{0x46}, 32), reason, age+1)
		}
	}
	pending := []string{"FEW-1", "MANY-1", "MANY-2", "MANY-3"}
	for _, serial := range pending {
		f.lineage(serial, "private-"+serial, "reserved")
	}
	f.lineage(clash[0], "private-clash", "active")
	f.lineage(clash[1], "private-clash", "reserved")

	tally := &adeStatementTally{}
	config := f.h.ApplicationPool().Config()
	config.ConnConfig.Tracer = tally
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	age, err := osAssignmentAge()
	if err != nil {
		t.Fatal(err)
	}
	service := func(pageItems uint64) *aderead.Service {
		t.Helper()
		limits, err := adminapi.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		if pageItems != 0 {
			limits.PageItems = pageItems
		}
		s, err := aderead.NewService(pool, limits, 10000, age)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	full := service(0)
	serials := func(devices []aderead.Device) []string {
		out := []string{}
		for _, d := range devices {
			out = append(out, d.Serial)
		}
		return out
	}

	filtered := func(enrolment string) func(string) (aderead.Page, error) {
		return func(prefix string) (aderead.Page, error) {
			page, err := full.FilteredList(f.ctx, f.session, "", aderead.Filters{Serial: prefix, Enrolment: enrolment})
			return page.Page, err
		}
	}
	for _, read := range []struct {
		name      string
		list      func(string) (aderead.Page, error)
		few, many []string
	}{
		{"full page", func(prefix string) (aderead.Page, error) { return full.Search(f.ctx, f.session, "", prefix) }, few, many},
		{"filtered page", filtered(""), few, many},
		{"enrolled only", filtered("enrolled"), few[1:], many[4:]},
		{"awaiting only", filtered("awaiting"), few[:1], many[:4]},
	} {
		t.Run(read.name, func(t *testing.T) {
			ask := func(prefix string, want []string) (aderead.Page, map[string]int) {
				t.Helper()
				tally.take()
				page, err := read.list(prefix)
				counts := tally.take()
				if err != nil {
					t.Fatal(err)
				}
				if got := serials(page.Devices); !slices.Equal(got, want) || page.NextCursor != nil {
					t.Fatalf("devices = %v with cursor %v, want %v", got, page.NextCursor, want)
				}
				return page, counts
			}
			_, before := ask("FEW-", read.few)
			page, after := ask("MANY-", read.many)
			var total [2]int
			grown := []string{}
			for sql, n := range after {
				total[1] += n
				if n > before[sql] {
					grown = append(grown, fmt.Sprintf("%d to %d: %.90s", before[sql], n, sql))
				}
			}
			for _, n := range before {
				total[0] += n
			}
			t.Logf("%d statements for %d devices, %d for %d", total[0], len(few), total[1], len(many))
			if len(grown) > 0 {
				t.Errorf("the statements grow with the devices, from %d to %d:\n%s", total[0], total[1], strings.Join(grown, "\n"))
			}
			for _, d := range page.Devices {
				want, isEnrolled := enrolled[d.Serial]
				switch {
				case isEnrolled:
					got := d.Enrollment.Active
					if d.Enrollment.State != "active" || got == nil || d.Enrollment.Pending == nil || got.EnrolmentID != want.enrolment || got.Agent.Status != "high" || got.Agent.DeviceID == nil || *got.Agent.DeviceID != want.endpoint {
						t.Errorf("%s has another device's enrolment: %+v", d.Serial, d.Enrollment)
					}
				case slices.Contains(pending, d.Serial):
					if d.Enrollment.State != "pending" || d.Enrollment.Pending == nil || d.Enrollment.Active != nil {
						t.Errorf("%s is not pending: %+v", d.Serial, d.Enrollment)
					}
				default:
					if d.Enrollment.State != "unknown" {
						t.Errorf("%s gained an enrolment: %+v", d.Serial, d.Enrollment)
					}
				}
				if (d.LastRefusal != nil) != isEnrolled || d.ProfileName == nil || *d.ProfileName != "Fixture" {
					t.Errorf("%s has the wrong provider evidence: %+v", d.Serial, d)
				}
				// The enrolment filters have never read the sign-in attempts.
				detail, err := full.Get(f.ctx, f.session, d.ID)
				if err != nil {
					t.Fatal(err)
				}
				if isEnrolled && (detail.Device.SignIn == nil || detail.Device.SignIn.Reason == nil || *detail.Device.SignIn.Reason != "user-unknown") {
					t.Errorf("%s does not show its newest sign-in: %+v", d.Serial, detail.Device.SignIn)
				}
				if d.SignIn == nil {
					detail.Device.SignIn = nil
				}
				listed, _ := json.Marshal(d)
				alone, _ := json.Marshal(detail.Device)
				if !bytes.Equal(listed, alone) {
					t.Errorf("%s differs between the list and its own record:\n%s\n%s", d.Serial, listed, alone)
				}
			}
		})
	}

	t.Run("devices that claim one identifier conflict on one page", func(t *testing.T) {
		page, err := full.Search(f.ctx, f.session, "", "CLASH-")
		if err != nil || len(page.Devices) != 2 {
			t.Fatalf("page = %+v, error = %v", page, err)
		}
		for _, d := range page.Devices {
			if d.Enrollment.State != "conflict" || d.Enrollment.Active != nil || d.Enrollment.Pending != nil {
				t.Errorf("%s = %+v, want a conflict", d.Serial, d.Enrollment)
			}
		}
	})

	// Pages of one device make the filter look past several rows that do not
	// match, stop at the extra match, and continue from its cursor.
	t.Run("sparse matches keep their cursors", func(t *testing.T) {
		small := service(1)
		cursor, got := "", []string{}
		for range many {
			page, err := small.FilteredList(f.ctx, f.session, cursor, aderead.Filters{Serial: "MANY-", Enrolment: "enrolled"})
			if err != nil {
				t.Fatal(err)
			}
			if page.FleetNoProfileCount == nil || *page.FleetNoProfileCount != 0 {
				t.Fatalf("fleet count = %v, want 0", page.FleetNoProfileCount)
			}
			got = append(got, serials(page.Devices)...)
			if page.NextCursor == nil {
				break
			}
			cursor = *page.NextCursor
		}
		if !slices.Equal(got, many[4:]) {
			t.Fatalf("walked %v, want %v", got, many[4:])
		}
	})
}

func TestADEListIgnoresSupersededBrowser(t *testing.T) {
	t.Parallel()
	f := newADEReadFixture(t)
	const serial = "ADE-SIBLING"
	f.register(serial)
	f.exec(`INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,state,closed_reason,started_at,expires_at,abandoned_at)
 VALUES(gen_random_uuid(),'read-server',$1,'private','profile',sha256('device'),'abandoned','another-issued',now()-interval '1 minute',now()+interval '5 minutes',now())`, serial)
	if got := f.device(serial).SignIn; got != nil {
		t.Fatalf("settled sibling shown as latest sign-in: %+v", got)
	}
}
