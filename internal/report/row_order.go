package report

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

// rowSections puts the kinds of rows of one report in order. Two kinds with
// the same number are mixed.
var rowSections = map[string]string{
	"summary": "0", "non-compliant-reason": "1", "posture-rule": "2", "trend": "3",
	"required-absent": "0", "present-not-allowed": "0", "required-absent-aggregate": "1", "present-not-allowed-aggregate": "2",
	"package-outcome": "0", "target-outcome": "1",
	"coverage": "0", "fleet": "1", "severity": "2", "group": "3", "package": "4", "overdue-finding": "5",
	"title": "0", "assigned-mac": "0", "brew-package": "1", "ios-app": "2", "ios-app-device": "3",
}

// rowSortKey is a row's place in its report: sources give rows in the byte
// order of this key, and no two rows of one report have the same key. A page
// continues after the key of the last row sent, so the next one starts in the
// right place whatever rows came or went. PostgreSQL text has no NUL, so the
// joined parts compare as the parts do.
func rowSortKey(item Row) string {
	text := func(field string) string {
		value, _ := item[field].(string)
		return value
	}
	kind := text("kind")
	parts := []string{rowSections[kind]}
	add := func(values ...string) { parts = append(parts, values...) }
	tap, token := text("package"), ""
	if slash := strings.LastIndexByte(tap, '/'); slash >= 0 {
		tap, token = tap[:slash], tap[slash+1:]
	}
	switch kind {
	case "non-compliant-reason":
		add(text("reason"))
	case "posture-rule":
		add(place(posture.HomebrewRuleIDs, text("rule")))
	case "trend":
		// The published form drops final zeros, so it is not in time order.
		at, _ := time.Parse(time.RFC3339Nano, text("at"))
		add(at.UTC().Format("2006-01-02T15:04:05.000000000Z"), text("status"))
	case "package-version":
		add(text("packageKind"), tap, token, text("version"))
	case "required-absent":
		add(text("deviceID"), "0", place([]string{"formula", "cask"}, text("packageKind")), text("package"))
	case "present-not-allowed":
		add(text("deviceID"), "1", text("packageKind"), text("package"))
	case "required-absent-aggregate", "present-not-allowed-aggregate", "package":
		add(text("packageKind"), text("package"))
	case "package-outcome":
		add(text("packageKind"), text("package"), text("outcome"))
	case "target-outcome":
		add(text("targetID"), text("outcome"))
	case "endpoint-update-variant":
		add(text("endpointUpdateVariant"), text("deviceName"), text("deviceID"))
	case "severity":
		add(place(patchcompliance.Severities, text("severity")))
	case "group":
		add(strings.ToLower(text("groupName")), text("groupID"))
	case "overdue-finding":
		return overdueKey(item["deadlineAt"], text("deviceName"), text("deviceID"), text("package"), text("packageKind"), text("advisoryID"))
	case "title":
		add(text("title"), text("titleId"), "0")
	case "assigned-mac":
		add(text("title"), text("titleId"), "1", text("enrolmentId"))
	case "brew-package":
		add(text("packageKind"), token, tap)
	case "ios-app":
		add(text("bundleId"))
	case "ios-app-device":
		add(text("bundleId"), text("enrolmentId"))
	case "custom-attribute":
		add(text("deviceID"), text("definitionId"))
	}
	return strings.Join(parts, "\x00")
}

func place(order []string, value string) string {
	return fmt.Sprintf("%03d", slices.Index(order, value)+1)
}

func overdueKey(deadline any, name, id, pkg, kind, advisory string) string {
	known := "0"
	if deadline == nil {
		known = "1"
	}
	at, _ := deadline.(string)
	return strings.Join([]string{rowSections["overdue-finding"], known, at, name, id, pkg, kind, advisory}, "\x00")
}
