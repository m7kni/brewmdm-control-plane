package groups

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

func TestOperatorPurchasingDetailsCSVAndRulePreview(t *testing.T) {
	t.Parallel()
	f, groups, owner := startInventory(t)
	metadata, err := devicemeta.NewService(f.h.ApplicationPool(), devicemeta.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 65536, CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 1024, DetailImportRows: 20})
	if err != nil {
		t.Fatal(err)
	}
	device := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "Purchase fixture")
	unset := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "Unset fixture")
	f.deviceFacts(device, "PURCHASEFIXTURE", 0, 0)
	f.deviceFacts(unset, "UNSETFIXTURE", 0, 0)

	preview := func(document string) devicemeta.ImportPreview {
		t.Helper()
		result, err := metadata.PreviewImport(f.ctx, owner, document)
		if err != nil || result.Problem != nil {
			t.Fatalf("purchasing CSV preview = %+v, %v", result, err)
		}
		return result
	}
	apply := func(document string) devicemeta.ImportReceipt {
		t.Helper()
		plan := preview(document)
		if plan.Counts != (devicemeta.ImportCounts{Changed: 1}) || len(plan.Rows) != 1 ||
			plan.Rows[0].SerialNumber != "PURCHASEFIXTURE" || plan.Rows[0].DeviceID == nil || *plan.Rows[0].DeviceID != device {
			t.Fatalf("purchasing CSV did not target the device by serial: %+v", plan)
		}
		result, err := metadata.ApplyImport(f.ctx, owner, uuid.NewString(), devicemeta.ImportInput{CSV: document, PlanDigest: plan.PlanDigest})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	// The invalid rows would otherwise write to a known device. No date may
	// roll over to another day and no price may be rounded or treated as text.
	for _, test := range []struct{ field, value string }{{"warrantyEnd", "2028-02-30"}, {"price", "1e3"}} {
		plan := preview("serialNumber," + test.field + "\nPURCHASEFIXTURE," + test.value + "\n")
		if plan.Counts.Invalid != 1 || len(plan.Rows[0].Changes) != 0 {
			t.Fatalf("invalid %s row = %+v", test.field, plan)
		}
	}
	// The display name deliberately names the other endpoint. Only the serial
	// number identifies the row to update.
	applied := apply("serialNumber,deviceName,purchaseDate,supplier,orderNumber,warrantyEnd,leaseEnd,price\n" +
		"PURCHASEFIXTURE,Unset fixture,2028-02-29,=Supplier fixture,PO-TEST-1,2029-03-01,2030-03-01,0009007199254740993.0100\n")
	fields := map[string]string{
		"purchaseDate": "2028-02-29", "supplier": "=Supplier fixture", "orderNumber": "PO-TEST-1",
		"warrantyEnd": "2029-03-01", "leaseEnd": "2030-03-01", "price": "9007199254740993.01",
	}
	read := func() map[string]*string {
		t.Helper()
		view, err := metadata.ReadDetails(f.ctx, owner, device)
		if err != nil || view.SerialNumber == nil || *view.SerialNumber != "PURCHASEFIXTURE" {
			t.Fatalf("read device details = %+v, %v", view, err)
		}
		raw, err := json.Marshal(view.Details.DetailsInput)
		if err != nil {
			t.Fatal(err)
		}
		var values map[string]*string
		if err := json.Unmarshal(raw, &values); err != nil {
			t.Fatal(err)
		}
		return values
	}
	values := read()
	for field, value := range fields {
		if actual := values[field]; actual == nil || *actual != value {
			t.Errorf("%s = %v, want %s", field, actual, value)
		}
	}
	var auditData map[string]any
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT data FROM audit_events WHERE event_type='device.details.changed' AND subject_id=$1 AND actor_user_id=$2`, device, owner.UserID).Scan(&auditData); err != nil {
		t.Fatal(err)
	}
	wantAudit := map[string]any{"schemaVersion": 1.0, "source": "import", "importId": applied.ImportID, "fields": []any{"leaseEnd", "orderNumber", "price", "purchaseDate", "supplier", "warrantyEnd"}}
	if !reflect.DeepEqual(auditData, wantAudit) {
		t.Fatalf("purchase audit = %+v, want only changed field names and import receipt", auditData)
	}

	document, err := metadata.ExportDetails(f.ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(strings.NewReader(string(document))).ReadAll()
	if err != nil || len(records) != 3 {
		t.Fatalf("purchasing export = %q, %v", document, err)
	}
	// Export order is by device UUID, not by name or fixture creation order.
	bySerial := map[string][]string{records[1][0]: records[1], records[2][0]: records[2]}
	purchaseRow, unsetRow := bySerial["PURCHASEFIXTURE"], bySerial["UNSETFIXTURE"]
	if purchaseRow == nil || unsetRow == nil || purchaseRow[1] != "Purchase fixture" || unsetRow[1] != "Unset fixture" {
		t.Fatalf("purchasing export has incorrect device identities: %q", document)
	}
	for field, value := range fields {
		column := slices.Index(records[0], field)
		want := value
		if field == "supplier" {
			want = "'" + value
		}
		if column < 0 || purchaseRow[column] != want || unsetRow[column] != "" {
			t.Fatalf("purchasing export did not carry %s safely: %q", field, document)
		}
	}
	if plan := preview(string(document)); plan.Counts != (devicemeta.ImportCounts{Unchanged: 2}) {
		t.Fatalf("purchasing CSV round trip = %+v", plan)
	}

	for _, test := range []struct{ fact, op, value string }{
		{"purchase_date", "equals", "2028-02-29"}, {"supplier", "equals", "=Supplier fixture"}, {"order_number", "equals", "PO-TEST-1"},
		{"warranty_end", "less_than", "2029-03-02"}, {"lease_end", "greater_than", "2030-02-28"}, {"price", "greater_than", "9007199254740993.009"},
	} {
		rule := predicateRule("operator."+test.fact, test.op, test.value)
		f.wantCounts(groups, owner, test.fact, rule, PreviewCounts{Matching: 1, Unknown: 1})
		f.wantCounts(groups, owner, "not "+test.fact, not(rule), PreviewCounts{NotMatching: 1, Unknown: 1})
	}
	lease := predicateRule("operator.lease_end", "less_than", "2031-01-01")
	fleetOnly := f.customRole(authz.DeviceGroupsRead, authz.FleetRead)
	if _, err := groups.Preview(f.ctx, PreviewInput{UserID: fleetOnly.UserID, SessionID: fleetOnly.ID, Rule: lease}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator purchase rule with fleet.read alone = %v, want forbidden", err)
	}

	apply("serialNumber,leaseEnd,supplier\nPURCHASEFIXTURE,(clear),\n")
	cleared := read()
	if cleared["leaseEnd"] != nil || cleared["supplier"] == nil || *cleared["supplier"] != fields["supplier"] {
		t.Fatalf("clear marker or blank cell changed the wrong field: %+v", cleared)
	}
	f.wantCounts(groups, owner, "cleared lease", lease, PreviewCounts{Unknown: 2})

	// A direct edit replaces the editable values. Both an explicit null and
	// an omitted purchasing field clear values, unlike an omitted CSV cell.
	var edit devicemeta.DetailsInput
	if err := json.Unmarshal([]byte(`{"assetTag":null,"department":null,"location":null,"supplier":"Console supplier","price":"0","warrantyEnd":null}`), &edit); err != nil {
		t.Fatal(err)
	}
	if _, err := metadata.SetDetails(f.ctx, owner, device, uuid.NewString(), edit); err != nil {
		t.Fatal(err)
	}
	edited := read()
	date, hasDate := edited["purchaseDate"]
	warranty, hasWarranty := edited["warrantyEnd"]
	if edited["supplier"] == nil || *edited["supplier"] != "Console supplier" || edited["price"] == nil || *edited["price"] != "0" ||
		!hasDate || date != nil || !hasWarranty || warranty != nil {
		t.Fatalf("direct edit did not replace the operator values: %+v", edited)
	}
	auditData = nil
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT data FROM audit_events WHERE event_type='device.details.changed' AND subject_id=$1 AND actor_user_id=$2 AND data->>'source'='console'`, device, owner.UserID).Scan(&auditData); err != nil {
		t.Fatal(err)
	}
	wantAudit = map[string]any{"schemaVersion": 1.0, "source": "console", "fields": []any{"orderNumber", "price", "purchaseDate", "supplier", "warrantyEnd"}}
	if !reflect.DeepEqual(auditData, wantAudit) {
		t.Fatalf("console audit = %+v, want only changed field names", auditData)
	}
}

func TestOperatorTagsRuleMatchesWholeTagsAndKeepsAnEmptySetKnown(t *testing.T) {
	t.Parallel()
	f, groups, owner := startInventory(t)
	metadata, err := devicemeta.NewService(f.h.ApplicationPool(), devicemeta.Limits{PageItems: 3, CursorUTF8Bytes: 1024, ResponseBytes: 65536, CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 1024, DetailImportRows: 20})
	if err != nil {
		t.Fatal(err)
	}
	tagged := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "Tagged fixture")
	other := seedGroupEndpoint(f.ctx, t, f.h, owner.UserID, "Untagged fixture")
	f.deviceFacts(tagged, "TAGGEDFIXTURE", 0, 0)
	f.deviceFacts(other, "UNTAGGEDFIXTURE", 0, 0)

	receipt, err := metadata.ChangeTags(f.ctx, owner, devicemeta.TagsInput{DeviceIDs: []string{tagged}, Add: []string{" Loan pool ", "loan POOL", "kiosk"}})
	if err != nil || receipt.Changed != 1 || receipt.Unchanged != 0 {
		t.Fatalf("add tags = %+v, %v", receipt, err)
	}
	view, err := metadata.ReadDetails(f.ctx, owner, tagged)
	if err != nil || !slices.Equal(view.Details.Tags, []string{"Loan pool", "kiosk"}) {
		t.Fatalf("tags after add = %+v, %v", view.Details.Tags, err)
	}
	// A whole tag matches without regard to case. A part of a tag does not.
	for _, test := range []struct {
		op, value string
		want      PreviewCounts
	}{
		{"contains", "LOAN pool", PreviewCounts{Matching: 1, NotMatching: 1}},
		{"contains", "loan", PreviewCounts{NotMatching: 2}},
		{"not_contains", "kiosk", PreviewCounts{Matching: 1, NotMatching: 1}},
	} {
		f.wantCounts(groups, owner, test.op+" "+test.value, predicateRule("operator.tags", test.op, test.value), test.want)
	}

	// Removing a tag the device lacks and a repeat change nothing.
	again, err := metadata.ChangeTags(f.ctx, owner, devicemeta.TagsInput{DeviceIDs: []string{tagged, other}, Add: []string{"kiosk"}, Remove: []string{"absent"}})
	if err != nil || again.Changed != 1 || again.Unchanged != 1 {
		t.Fatalf("bulk change = %+v, %v", again, err)
	}
	if _, err := metadata.ChangeTags(f.ctx, owner, devicemeta.TagsInput{DeviceIDs: []string{tagged}, Add: []string{"a"}, Remove: []string{"A"}}); !errors.Is(err, devicemeta.ErrInvalidInput) {
		t.Fatalf("adding and removing one tag = %v, want invalid input", err)
	}
	if _, err := metadata.ChangeTags(f.ctx, owner, devicemeta.TagsInput{DeviceIDs: []string{tagged}, Add: []string{"b", "c", "d"}}); !errors.Is(err, devicemeta.ErrInvalidInput) {
		t.Fatalf("more tags than a device may hold = %v, want invalid input", err)
	}
	if _, err := metadata.ChangeTags(f.ctx, owner, devicemeta.TagsInput{DeviceIDs: []string{tagged, uuid.NewString()}, Add: []string{"b"}}); !errors.Is(err, devicemeta.ErrNotFound) {
		t.Fatalf("a device that does not exist = %v, want not found", err)
	}
	if _, err := metadata.ChangeTags(f.ctx, owner, devicemeta.TagsInput{DeviceIDs: []string{tagged, other}, Remove: []string{"loan pool"}}); err != nil {
		t.Fatal(err)
	}
	f.wantCounts(groups, owner, "tag removed", predicateRule("operator.tags", "contains", "loan pool"), PreviewCounts{NotMatching: 2})

	var auditData map[string]any
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT data FROM audit_events WHERE event_type='device.details.changed' AND subject_id=$1 AND actor_user_id=$2 ORDER BY occurred_at LIMIT 1`, tagged, owner.UserID).Scan(&auditData); err != nil {
		t.Fatal(err)
	}
	if want := map[string]any{"schemaVersion": 1.0, "source": "console", "fields": []any{"tags"}}; !reflect.DeepEqual(auditData, want) {
		t.Fatalf("tag audit = %+v, want only the field name", auditData)
	}
}
