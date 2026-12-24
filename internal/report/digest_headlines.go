package report

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

// digestDocument is the projection used for mail. The stored report and the
// on-demand export retain the full documents, including detailed device facts.
type digestDocument struct {
	Type         Type         `json:"type"`
	Window       Window       `json:"window"`
	GeneratedAt  time.Time    `json:"generatedAt"`
	Availability Availability `json:"availability"`
	Rows         []Row        `json:"rows"`
	RowsOmitted  bool         `json:"rowsOmitted"`
}

func parseDigestDocuments(stored string) ([]*digestDocument, error) {
	var documents []*digestDocument
	decoder := json.NewDecoder(strings.NewReader(stored))
	decoder.UseNumber() // Stored counts must not round through float64.
	if err := decoder.Decode(&documents); err != nil || len(documents) == 0 {
		return nil, ErrUnavailable
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, ErrUnavailable
	}
	for _, doc := range documents {
		if doc == nil {
			return nil, ErrUnavailable
		}
	}
	return documents, nil
}

func digestHeadlines(stored string) (string, error) {
	documents, err := parseDigestDocuments(stored)
	if err != nil {
		return "", err
	}
	return formatDigestHeadlines(documents), nil
}

func formatDigestHeadlines(documents []*digestDocument) string {
	var headlines []string
	for _, doc := range documents {
		if headline := doc.headline(); headline != "" {
			headlines = append(headlines, headline)
		}
	}
	if len(headlines) == 0 {
		return "Headline counts unavailable. Open reports to see the details."
	}
	return strings.Join(headlines, "\n\n")
}

func (doc *digestDocument) headline() string {
	var label, counts string
	var historical bool
	switch doc.Type {
	case CompliancePosture:
		label = "Compliance posture"
		if n, totals := digestRowTotals(doc.Rows, "summary", "compliant", "nonCompliant", "unknown"); n == 1 && totals != nil &&
			totals[1] <= math.MaxInt64-totals[0] && totals[2] <= math.MaxInt64-totals[0]-totals[1] {
			counts = fmt.Sprintf("%d of %d devices compliant; %d non-compliant, %d unknown.", totals[0], totals[0]+totals[1]+totals[2], totals[1], totals[2])
		}
	case SoftwareInventory:
		label = "Software inventory"
		if n, totals := digestRowTotals(doc.Rows, "package-version", "deviceCount"); totals != nil && digestRowsPresent(doc.Rows, n) {
			counts = fmt.Sprintf("%d package-version records across %d package-device installations.", n, totals[0])
		}
	case PolicyViolations:
		label = "Policy violations"
		counts = digestViolationCounts(doc.Rows, doc.RowsOmitted)
	case OperationOutcomes:
		label, historical = "Operation outcomes", true
		counts = digestOperationCounts(doc.Rows)
	case EndpointUpdateVariants:
		label = "Agent update variants"
		counts = digestVariantCounts(doc.Rows)
	case PatchCompliance:
		label, historical = "Patch compliance", true
		if n, totals := digestRowTotals(doc.Rows, "fleet", "affectedDevices", "devices", "openFindings", "overdueFindings", "fixedFindings", "timeToPatchDenominator"); n == 1 && totals != nil {
			counts = fmt.Sprintf("%d of %d devices affected; %d open findings, %d overdue; %d fixed in window (%d fixes measured).", totals[0], totals[1], totals[2], totals[3], totals[4], totals[5])
		}
	default:
		return ""
	}
	if counts == "" {
		counts = "Headline counts unavailable."
	}
	if historical {
		if !doc.Availability.Complete {
			counts = "Counts unavailable for this incomplete report window."
		}
		return fmt.Sprintf("%s: %s\nReport window: %s to %s (end excluded)", label, counts, digestTimestamp(doc.Window.Start), digestTimestamp(doc.Window.End))
	}
	return fmt.Sprintf("%s: %s\nSnapshot: %s", label, counts, digestTimestamp(doc.GeneratedAt))
}

// An explicit empty array is evidence of no rows; null or a non-empty
// array without the expected row kind is not.
func digestRowsPresent(rows []Row, matching int) bool {
	return rows != nil && (len(rows) == 0 || matching > 0)
}

func digestViolationCounts(rows []Row, rowsOmitted bool) string {
	if rowsOmitted {
		_, missing := digestRowTotals(rows, "required-absent-aggregate", "deviceCount")
		_, disallowed := digestRowTotals(rows, "present-not-allowed-aggregate", "deviceCount")
		if len(rows) == 0 || missing == nil || disallowed == nil {
			return ""
		}
		return fmt.Sprintf(digestViolationFormat, missing[0], disallowed[0])
	}
	missing, _ := digestRowTotals(rows, "required-absent")
	disallowed, _ := digestRowTotals(rows, "present-not-allowed")
	missingAggregates, _ := digestRowTotals(rows, "required-absent-aggregate")
	disallowedAggregates, _ := digestRowTotals(rows, "present-not-allowed-aggregate")
	if !digestRowsPresent(rows, missing+disallowed) || missing == 0 && missingAggregates > 0 || disallowed == 0 && disallowedAggregates > 0 {
		return ""
	}
	return fmt.Sprintf(digestViolationFormat, missing, disallowed)
}

const digestViolationFormat = "Missing required packages: %d; disallowed packages present: %d (device and package pairs)."

// Sum one grouping only. Package and target rows are two views of the same
// terminal operations; the total in each package row also repeats by outcome.
func digestOperationCounts(rows []Row) string {
	var matching int
	var succeeded, total int64
	for _, row := range rows {
		if row["kind"] != "package-outcome" {
			continue
		}
		count, ok := digestCount(row["operationCount"])
		if !ok || count > math.MaxInt64-total {
			return ""
		}
		matching++
		total += count
		switch row["outcome"] {
		case "succeeded":
			succeeded += count
		case "failed", "cancelled", "expired", "target-authority-revoked":
		default:
			return ""
		}
	}
	if !digestRowsPresent(rows, matching) {
		return ""
	}
	return fmt.Sprintf("%d of %d terminal operation targets succeeded.", succeeded, total)
}

func digestVariantCounts(rows []Row) string {
	var production, test int
	for _, row := range rows {
		if row["kind"] != "endpoint-update-variant" {
			continue
		}
		switch row["endpointUpdateVariant"] {
		case "production":
			production++
		case "test":
			test++
		default:
			return ""
		}
	}
	if !digestRowsPresent(rows, production+test) {
		return ""
	}
	return fmt.Sprintf("Macs on production: %d; Macs on test: %d.", production, test)
}

func digestRowTotals(rows []Row, kind string, fields ...string) (int, []int64) {
	var matching int
	totals := make([]int64, len(fields))
	for _, row := range rows {
		if row["kind"] != kind {
			continue
		}
		matching++
		for i, field := range fields {
			count, ok := digestCount(row[field])
			if !ok || count > math.MaxInt64-totals[i] {
				return 0, nil
			}
			totals[i] += count
		}
	}
	return matching, totals
}

func digestCount(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	count, err := number.Int64()
	return count, err == nil && count >= 0
}

func digestTimestamp(value time.Time) string { return value.UTC().Format(time.RFC3339Nano) }
