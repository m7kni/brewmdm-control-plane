package setupprogress

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func TestSetupProgressReadsOnlySelectedAgentPackage(t *testing.T) {
	t.Parallel()
	const channel = "setup-channel"
	// A previous declaration's result coexists with the selected declaration.
	// Its receipt name also matches the requested bundle, not the selected DDM identifier.
	const older = `{"identifier":"com.example.agent","declaration-identifier":"older-declaration","state":"failed"}`
	const selected = `{"identifier":"selected-receipt","declaration-identifier":"selected-declaration","state":"installed","version":"2.0"}`
	const otherReceipt = `{"identifier":"other-receipt","declaration-identifier":"selected-declaration","state":"failed"}`
	for _, tc := range []struct {
		name, packages, want string
		stale                bool
		future               bool
	}{
		{name: "current unique declaration", packages: `[` + older + `,` + selected + `]`, want: ReasonAgentNotConnected},
		{name: "non-unique declaration receipt", packages: `[` + older + `,` + selected + `,` + otherReceipt + `]`, want: ReasonAgentWaiting},
		{name: "previous generation projection", packages: `[` + older + `,` + selected + `]`, want: ReasonAgentWaiting, stale: true},
		{name: "receipt after database time", packages: `[` + older + `,` + selected + `]`, want: ReasonAgentWaiting, future: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enrolment, request, report := uuid.New(), uuid.New(), uuid.New()
			current := pgtype.UUID{Bytes: uuid.New(), Valid: true}
			projected := current
			if tc.stale {
				projected = pgtype.UUID{Bytes: uuid.New(), Valid: true}
			}
			observedAt := *at(2)
			if tc.future {
				observedAt = *at(4)
			}
			document, err := statusfacts.Apply(statusfacts.Unreported(), []statusfacts.ItemValue{{Name: "package.list", Value: json.RawMessage(tc.packages)}}, true, report, observedAt, []string{"package.list"})
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			tx := &setupSelectionTx{readRow: func(query string, args []any) setupSelectionRow {
				switch {
				case len(args) == 0 && query == "-- name: DatabaseNow :one\nSELECT clock_timestamp()::timestamptz AS database_now\n":
					// Only the exact, table-free clock read may bypass the selection checks.
					return func(dest ...any) error {
						*dest[0].(*pgtype.Timestamptz) = pgtype.Timestamptz{Time: *at(3), Valid: true}
						return nil
					}
				case len(args) == 3 && args[0] == channel && args[1] == enrolment && args[2] == current &&
					strings.Contains(query, "LEFT JOIN mdm_setup_agent_contacts contact") &&
					strings.Contains(query, "FROM policy_application_acknowledgements ack") &&
					strings.HasSuffix(query, "WHERE c.device_channel_id=$1"):
					// There is no correlated agent for this package-only fixture.
					return func(...any) error { return pgx.ErrNoRows }
				case len(args) == 2 && args[0] == enrolment && args[1] == current &&
					strings.Contains(query, "FROM mdm_agent_package_deliveries WHERE enrolment_id=$1 AND superseded_at IS NULL AND "+appinstall.AgentStepPredicate("bundle_identifier")) && strings.HasSuffix(query, "LIMIT 1"):
					return func(dest ...any) error {
						*dest[0].(*uuid.UUID) = request
						*dest[1].(**uuid.UUID) = nil
						*dest[2].(*bool) = true
						*dest[3].(*time.Time) = *at(1)
						return nil
					}
				case len(args) == 2 && args[0] == enrolment && args[1] == request &&
					strings.Contains(query, "WHERE delivery.enrolment_id=$1 AND delivery.route='declaration'") && strings.HasSuffix(query, " AND delivery.id=$2"):
					return func(dest ...any) error {
						*dest[0].(*string) = request.String()
						*dest[1].(*string) = "selected-declaration"
						*dest[2].(*string) = "com.example.agent"
						*dest[3].(*string) = "2.0"
						*dest[4].(*time.Time) = *at(1)
						*dest[5].(*bool) = true
						*dest[6].(*bool) = false
						return nil
					}
				case len(args) == 1 && args[0] == enrolment && strings.HasSuffix(query, "WHERE enrolment.id=$1"):
					return func(dest ...any) error {
						*dest[0].(**int) = &document.SchemaVersion
						*dest[1].(*[]byte) = raw
						*dest[2].(*pgtype.UUID) = current
						*dest[3].(*pgtype.UUID) = projected
						*dest[4].(*bool) = true
						return nil
					}
				default:
					return func(...any) error { return errors.New("read outside the selected delivery and enrolment") }
				}
			}}
			service := Service{limits: Limits{RequiredItems: 2}}
			evidence, err := service.readAgent(t.Context(), tx, enrolment, channel, current, *at(3))
			if err != nil {
				t.Fatalf("selected package status: %v", err)
			}
			got := judgeAgent(evidence)
			wantState := StateWaiting
			if tc.want == ReasonAgentNotConnected {
				wantState = StateUnknown
				selected := evidence.delivery.declared
				if selected == nil || selected.ObservedAt == nil || !selected.ObservedAt.Equal(observedAt) {
					t.Fatalf("selected package evidence = %+v, want observation at %v", selected, observedAt)
				}
				if got.at != nil {
					t.Fatalf("installation time used for agent contact: %v", got.at)
				}
			}
			if got.state != wantState || got.reason != tc.want {
				t.Fatalf("agent task = %s %s, want %s %s", got.state, got.reason, wantState, tc.want)
			}
		})
	}
}

// This fake transaction has no database or network connection. Setup may
// select the latest request and read its status, but may not request a list.
type setupSelectionTx struct {
	pgx.Tx
	readRow func(string, []any) setupSelectionRow
}

func (*setupSelectionTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("setup requested package history instead of one delivery")
}

func (tx *setupSelectionTx) QueryRow(_ context.Context, query string, args ...any) pgx.Row {
	return tx.readRow(query, args)
}

type setupSelectionRow func(...any) error

func (row setupSelectionRow) Scan(dest ...any) error { return row(dest...) }
