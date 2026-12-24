package report

import (
	"bytes"
	"encoding/csv"
	"slices"
	"testing"
	"time"
)

func TestEveryReportProtectsCSVText(t *testing.T) {
	for _, kind := range Types {
		t.Run(string(kind), func(t *testing.T) {
			column := map[Type]string{
				CompliancePosture: "rule", SoftwareInventory: "package", PolicyViolations: "package",
				OperationOutcomes: "targetID", EndpointUpdateVariants: "deviceName", PatchCompliance: "groupName",
				TitlePatch: "title", CustomAttributes: "attributeName",
			}[kind]
			if column == "" {
				t.Fatal("missing text column fixture")
			}
			values := []string{"=1+1", " +2", "-3", "@name", "\ttext", "\u00a0\ntext", " ＝1", "＋2", "－3", "＠name", "\ufeff=1"}
			doc := Document{Type: kind}
			for _, value := range values {
				doc.Rows = append(doc.Rows, Row{"kind": "example", column: value})
			}
			doc.Rows = append(doc.Rows, Row{"kind": "example", column: "text;=1"})
			body, err := documentCSV(doc)
			if err != nil {
				t.Fatal(err)
			}
			at := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
			files, err := digestCSVAttachments([]*digestDocument{{Type: kind, Window: Window{Start: at.Add(-time.Hour), End: at}, Rows: doc.Rows}})
			if err != nil || len(files) != 1 || !bytes.Equal(files[0].Content, body) {
				t.Fatalf("emailed CSV differs from the report download: %v", err)
			}
			records, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
			if err != nil || len(records) != len(doc.Rows)+1 {
				t.Fatalf("rows: %d, %v", len(records), err)
			}
			i := slices.Index(records[0], column)
			if i < 0 {
				t.Fatalf("missing %s", column)
			}
			for j, value := range values {
				if got := records[j+1][i]; got != "'"+value {
					t.Errorf("%s: got %q, want guarded %q", column, got, value)
				}
			}
			if !bytes.Contains(body, []byte("\"text;=1\"")) {
				t.Error("text containing a regional delimiter was not quoted")
			}
		})
	}
}
