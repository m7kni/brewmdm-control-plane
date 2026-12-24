package deviceread

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func TestExchangeReleaseStatusInDeviceView(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	phone := seedIOSPhone(ctx, t, h, "exchange-release-phone", true)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, phone.enrolment, "exchange-release-test"); err != nil {
		t.Fatal(err)
	}
	report := func(items string) {
		t.Helper()
		wire := fmt.Sprintf(`{"StatusItems":%s,"FullReport":false,"Errors":[]}`, items)
		if _, err := engine.Serve(ctx, phone.request("status", []byte(wire))); err != nil {
			t.Fatal(err)
		}
	}
	read := func() map[string]string {
		t.Helper()
		result := map[string]string{}
		err := pgxBeginReadOnly(ctx, h, func(tx pgx.Tx) error {
			view, err := readMDMDeclarative(ctx, tx, phone.channel, 100)
			if err != nil {
				return err
			}
			for _, channel := range view.Channels {
				for _, fact := range channel.StatusFacts {
					if strings.HasPrefix(fact.Path, "account.list.exchange[") {
						var row map[string]json.RawMessage
						if err := json.Unmarshal(fact.Value, &row); err != nil {
							return err
						}
						if row["graph-support"] != nil || row["graph-migration-state"] != nil {
							t.Error("macOS-only Exchange fields appeared on iOS")
						}
						result[string(row["identifier"])] = string(row["protocol-type"])
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	const accounts = `"account.list.exchange":[{"identifier":"one","protocol-type":"Graph","graph-support":"supported"},{"identifier":"two","protocol-type":"EAS"}]`
	for _, version := range []string{"26.4", "27.0", "27.2.1"} {
		report(fmt.Sprintf(`{"device.operating-system.version":%q,"device.operating-system.build-version":"fixture-build",%s}`, version, accounts))
		if got := read(); len(got) != 2 || got[`"one"`] != "" || got[`"two"`] != "" {
			t.Fatalf("version %s did not retain the older row shape: %v", version, got)
		}
	}
	report(`{"device.operating-system.version":"27.3",` + accounts + `}`)
	if got := read(); got[`"one"`] != `"Graph"` || got[`"two"`] != `"EAS"` {
		t.Fatalf("27.3 did not report both protocols: %v", got)
	}
	report(`{"account.list.exchange":[{"identifier":"one","protocol-type":"EAS"},{"identifier":"two","_removed":true}]}`)
	if got := read(); len(got) != 1 || got[`"one"`] != `"EAS"` {
		t.Fatalf("incremental change and removal did not replace the account facts: %v", got)
	}
	report(`{"device.operating-system.build-version":"another-build"}`)
	if got := read(); len(got) != 1 || got[`"one"`] != `"EAS"` {
		t.Fatalf("a build refresh changed the last account report: %v", got)
	}
	report(`{"device.operating-system.version":"27.2"}`)
	if got := read(); len(got) != 1 || got[`"one"`] != "" {
		t.Fatalf("older OS did not withdraw 27.3 fields: %v", got)
	}
	report(`{"device.operating-system.version":"27.3.1"}`)
	if got := read(); len(got) != 1 || got[`"one"`] != `"EAS"` {
		t.Fatalf("patch release did not restore last-reported Exchange status: %v", got)
	}
	report(`{"device.operating-system.version":"27.4","account.list.exchange":[{"identifier":"one","protocol-type":"Graph"}]}`)
	if got := read(); got[`"one"`] != `"Graph"` {
		t.Fatalf("later release omitted protocol: %v", got)
	}
	// A later DeviceInformation reply can confirm the same OS without a build.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_device_os_observations SET source_kind='device_information', source_id=$2, observed_at=clock_timestamp() WHERE device_channel_id=$1`, phone.channel, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if got := read(); len(got) != 1 || got[`"one"`] != `"Graph"` {
		t.Fatalf("DeviceInformation refresh withdrew protocol: %v", got)
	}
}

func TestExchangeMacUsesSystemVersionAndReportsMigrationOnUserChannel(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	mac := seedMacEndpoint(ctx, t, h, "exchange-release-mac")
	user := uuid.New()
	const userChannel = "exchange-user"
	normalised := mac.channel + ":" + userChannel
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users (user_channel_id, device_channel_id) VALUES ($1,$2)`, userChannel, mac.channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,user_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$3,$4,'user','topic','magic','aa',true,1,true)`, user, normalised, mac.channel, userChannel); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	for _, enrolment := range []uuid.UUID{mac.enrolment, user} {
		if err := engine.Enable(ctx, enrolment, "exchange-release-test"); err != nil {
			t.Fatal(err)
		}
	}
	send := func(userScope, full bool, items string) {
		t.Helper()
		wire := fmt.Sprintf(`{"StatusItems":%s,"FullReport":%t,"Errors":[]}`, items, full)
		request := mac.request("status", []byte(wire))
		if userScope {
			request.EnrolmentID = user
			request.Channel.Type = "user"
			request.Channel.NormalisedID = normalised
			request.Channel.UserChannelID = userChannel
		}
		if _, err := engine.Serve(ctx, request); err != nil {
			t.Fatal(err)
		}
	}
	read := func() map[string]json.RawMessage {
		t.Helper()
		var row map[string]json.RawMessage
		err := pgxBeginReadOnly(ctx, h, func(tx pgx.Tx) error {
			view, err := readMDMDeclarative(ctx, tx, mac.channel, 100)
			if err != nil {
				return err
			}
			for _, channel := range view.Channels {
				if channel.EnrolmentID != user.String() {
					continue
				}
				for _, fact := range channel.StatusFacts {
					if fact.Path == "account.list.exchange[fixture-account]" {
						return json.Unmarshal(fact.Value, &row)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	const version = `"device.operating-system.version":"27.3"`
	send(true, false, `{`+version+`,"account.list.exchange":[{"identifier":"fixture-account","protocol-type":"EWS","graph-support":"supported"}]}`)
	if row := read(); row["identifier"] == nil || row["graph-support"] != nil {
		t.Fatalf("a user channel chose its own OS version: %s", row)
	}
	send(false, false, `{`+version+`}`)
	send(true, false, `{"account.list.exchange":[{"identifier":"fixture-account","protocol-type":"EWS","graph-support":"supported","graph-migration-state":{"mail":"converting","contacts":"eligible","other":"unknown"}}]}`)
	if row := read(); string(row["graph-support"]) != `"supported"` || string(row["graph-migration-state"]) != `{"contacts":"eligible","mail":"converting"}` {
		t.Fatalf("mailbox classification and recognised migration states did not reach the view: %s", row)
	}
	// A full system report has a different digest but the same OS version
	// evidence. The user channel has not refreshed its incremental row.
	send(false, true, `{`+version+`}`)
	if row := read(); string(row["protocol-type"]) != `"EWS"` || string(row["graph-support"]) != `"supported"` || string(row["graph-migration-state"]) != `{"contacts":"eligible","mail":"converting"}` {
		t.Fatal("same-version system refresh pruned unchanged user Exchange status")
	}
	send(true, false, `{"account.list.exchange":[{"identifier":"fixture-account","protocol-type":"Graph","graph-migration-state":{"mail":"failed","other":"migrated"}}]}`)
	if row := read(); row["graph-support"] != nil || string(row["protocol-type"]) != `"Graph"` || string(row["graph-migration-state"]) != `{"mail":"failed","other":"migrated"}` {
		t.Fatalf("the reported failure and migrated class did not replace the previous states: %s", row)
	}
	send(true, false, `{"account.list.exchange":[{"identifier":"fixture-account","_removed":true}]}`)
	if row := read(); row != nil {
		t.Fatalf("removed account still appears: %s", row)
	}
}
