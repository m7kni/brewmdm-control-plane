package deviceread

import (
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func TestBetaEnrolmentStatusFollowsReportedValueAndTarget(t *testing.T) {
	t.Parallel()
	const path = "softwareupdate.beta-enrollment"
	const programme = `{"StatusItems":{"softwareupdate":{"beta-enrollment":"Example Beta Programme"}},"Errors":[]}`
	ctx := t.Context()
	h := startDeviceReadHarness(t)
	mac := seedMacEndpoint(ctx, t, h, "beta-status-mac")
	phone := seedIOSPhone(ctx, t, h, "beta-status-phone", false)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	for _, target := range []iosPhone{mac, phone} {
		if err := engine.Enable(ctx, target.enrolment, "beta-status-fixture"); err != nil {
			t.Fatal(err)
		}
	}
	report := func(t *testing.T, target iosPhone, raw string) {
		t.Helper()
		if _, err := engine.Serve(ctx, target.request("status", []byte(raw))); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(t *testing.T, target iosPhone, want string) {
		t.Helper()
		var got string
		if err := pgxBeginReadOnly(ctx, h, func(tx pgx.Tx) error {
			result, err := readMDMDeclarative(ctx, tx, target.channel, 100)
			if err != nil {
				return err
			}
			if len(result.Channels) != 1 {
				t.Fatalf("expected one declarative channel, got %d", len(result.Channels))
			}
			for _, fact := range result.Channels[0].StatusFacts {
				if fact.Path == path {
					got = string(fact.Value)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("beta status differed: present=%t, want present=%t", got != "", want != "")
		}
	}

	t.Run("supervised Mac reports enrolment and explicit absence", func(t *testing.T) {
		expect(t, mac, "")
		report(t, mac, programme)
		expect(t, mac, `"Example Beta Programme"`)
		report(t, mac, `{"StatusItems":{"softwareupdate.beta-enrollment":""},"Errors":[]}`)
		expect(t, mac, `""`)
	})
	t.Run("unsupervised iPhone can report", func(t *testing.T) {
		report(t, phone, programme)
		expect(t, phone, `"Example Beta Programme"`)
	})
	t.Run("explicit Apple item error invalidates a contradictory value", func(t *testing.T) {
		report(t, mac, `{"StatusItems":{"softwareupdate.beta-enrollment":"Example Beta Programme"},"Errors":[{"StatusItem":"softwareupdate.beta-enrollment","Reasons":[{"Code":"unavailable"}]}]}`)
		expect(t, mac, "")
	})
	t.Run("non-string is not a programme name", func(t *testing.T) {
		report(t, mac, programme)
		report(t, mac, `{"StatusItems":{"softwareupdate.beta-enrollment":{"Token":"synthetic-marker"}},"Errors":[]}`)
		expect(t, mac, "")
	})
	t.Run("unsupervised Mac cannot report", func(t *testing.T) {
		report(t, mac, programme)
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, mac.enrolment); err != nil {
			t.Fatal(err)
		}
		expect(t, mac, "")
		// Different report body so the engine must process it rather than
		// treat it as the last applied replay.
		report(t, mac, `{"StatusItems":{"softwareupdate.beta-enrollment":"Another Beta Programme"},"Errors":[]}`)
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, mac.enrolment); err != nil {
			t.Fatal(err)
		}
		expect(t, mac, "") // No evidence from the ineligible report survives.
	})
}
