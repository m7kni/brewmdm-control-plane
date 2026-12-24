package advisory

import (
	"cmp"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applist"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
)

// #1573: macOS can list a placeholder row beside an app. The view and the reader of
// raw answers have one rule for it, each in its own language. The same answers must
// leave both with the same installed copies, and with one copy where it says so.
func TestAdvisoryAppsLeaveOutThePlaceholdersThatApplistDoes(t *testing.T) {
	t.Parallel()
	type app = map[string]any
	const id = "com.example.tool"
	installed := app{"Identifier": id, "ShortVersion": "1.2.3", "Version": "123", "BundleSize": uint64(4096), "Installing": false}
	placeholder := func(change app) app {
		row := app{"Identifier": id, "ShortVersion": "1.2.3", "Version": "1.2.3", "BundleSize": uint64(1), "Installing": false}
		for key, value := range change {
			if row[key] = value; value == nil {
				delete(row, key)
			}
		}
		return row
	}
	installing := app{"Identifier": id, "ShortVersion": "2.0", "Version": "200", "BundleSize": uint64(4096), "Installing": true}
	type copyOf struct {
		Version string
		Certain bool // the only copy, and so assessed
	}
	for _, test := range []struct {
		name string
		rows []any
		want []copyOf
	}{
		{"placeholder after the app", []any{installed, placeholder(nil)}, []copyOf{{"1.2.3", true}}},
		{"placeholder before the app", []any{placeholder(nil), installed}, []copyOf{{"1.2.3", true}}},
		{"placeholder of another version", []any{installed, placeholder(app{"ShortVersion": "9", "Version": "9"})}, []copyOf{{"1.2.3", true}}},
		{"placeholder without a size", []any{installed, placeholder(app{"BundleSize": nil})}, []copyOf{{"1.2.3", true}}},
		{"placeholder of size 0", []any{installed, placeholder(app{"BundleSize": uint64(0)})}, []copyOf{{"1.2.3", true}}},
		{"placeholder without a version", []any{installed, placeholder(app{"ShortVersion": nil, "Version": nil})}, []copyOf{{"1.2.3", true}}},
		{"placeholder that says nothing of installing", []any{installed, placeholder(app{"Installing": nil})}, []copyOf{{"1.2.3", true}}},
		{"placeholder beside an app that is installing", []any{installing, placeholder(nil)}, nil},
		{"row of size 1 that is installing", []any{installed, placeholder(app{"Installing": true})}, []copyOf{{"1.2.3", false}}},
		{"small row with two versions", []any{installed, placeholder(app{"Version": "77"})}, []copyOf{{"1.2.3", false}}},
		{"second copy with a size", []any{installed, placeholder(app{"ShortVersion": "2", "Version": "2", "BundleSize": uint64(2)})}, []copyOf{{"1.2.3", false}, {"2", false}}},
		{"small row alone", []any{placeholder(nil)}, []copyOf{{"1.2.3", true}}},
		{"small row beside another app", []any{placeholder(nil), app{"Identifier": "com.example.other", "ShortVersion": "5", "Version": "5", "BundleSize": uint64(4096)}}, []copyOf{{"1.2.3", true}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			raw, err := plist.Marshal(app{"Status": "Acknowledged", "InstalledApplicationList": test.rows})
			if err != nil {
				t.Fatal(err)
			}
			var answer map[string]any
			if err := plist.Unmarshal(raw, &answer); err != nil {
				t.Fatal(err)
			}
			rows, _ := answer["InstalledApplicationList"].([]any)
			var byReader []copyOf
			var copies int
			for _, row := range applist.WithoutPlaceholders(rows) {
				item, _ := row.(app)
				if item["Identifier"] != id {
					continue
				}
				copies++
				if applist.Settled(item) {
					version, _ := item["ShortVersion"].(string)
					if entry := (copyOf{Version: version}); !slices.Contains(byReader, entry) {
						byReader = append(byReader, entry)
					}
				}
			}
			for i := range byReader {
				byReader[i].Certain = copies == 1
			}
			slices.SortFunc(byReader, func(a, b copyOf) int { return cmp.Compare(a.Version, b.Version) })

			h := startAdvisoryReadSchema(t)
			ctx, pool := t.Context(), h.ApplicationPool()
			device, command, queue := uuid.New(), uuid.New(), uuid.New()
			seed := func(statement string, args ...any) {
				t.Helper()
				if _, err := pool.Exec(ctx, statement, args...); err != nil {
					t.Fatal(err)
				}
			}
			seed(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES('fixture-mac','macos','Mac',gen_random_uuid())`)
			seed(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'fixture-mac','fixture-mac','device','fixture','fixture','a0',true,1)`, device)
			seed(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','fixture',clock_timestamp()+interval '1 hour')`, command, command.String())
			seed(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, device, command)
			seed(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged',$4)`, queue, device, command, raw)
			facts, err := inventory.Project("InstalledApplicationList", raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, fact := range facts {
				value, err := json.Marshal(fact.Value)
				if err != nil {
					t.Fatal(err)
				}
				seed(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'InstalledApplicationList',$3,$4,clock_timestamp())`, device, command, fact.Path, value)
			}
			found, err := pool.Query(ctx, `SELECT version,unambiguous FROM advisory_current_mdm_apps WHERE bundle=$1 ORDER BY version COLLATE "C"`, id)
			if err != nil {
				t.Fatal(err)
			}
			defer found.Close()
			var byView []copyOf
			for found.Next() {
				var row copyOf
				if err := found.Scan(&row.Version, &row.Certain); err != nil {
					t.Fatal(err)
				}
				byView = append(byView, row)
			}
			if err := found.Err(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(byView, test.want) || !reflect.DeepEqual(byReader, test.want) {
				t.Fatalf("the view has %+v and the reader %+v, want %+v", byView, byReader, test.want)
			}
		})
	}
}
