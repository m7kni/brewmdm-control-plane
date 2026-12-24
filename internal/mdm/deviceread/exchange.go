package deviceread

import (
	"encoding/json"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

const exchangeStatusItem = "account.list.exchange"

// The validation target supplies the physical OS even on a user channel.
// Scope the last reported account after incremental replacement and removal,
// leaving the raw receipt and versioned typed views unchanged.
func scopeExchangeStatus(facts []MDMDeclarativeFact, target schema.Target, document statusfacts.DeviceFacts) error {
	usable := false
	for _, item := range document.Items {
		if item.StatusItem == exchangeStatusItem {
			usable = item.State == "reported" || item.State == "partial"
			break
		}
	}
	eligible := usable && schema.Apple27_3OrLater(target) && schema.Validate(schema.FamilyStatusItem, exchangeStatusItem, target) == nil
	for i := range facts {
		fact := &facts[i]
		if !strings.HasPrefix(fact.Path, exchangeStatusItem+"[") {
			continue
		}
		var row map[string]json.RawMessage
		if err := json.Unmarshal(fact.Value, &row); err != nil {
			return err
		}
		protocol, hasProtocol := row["protocol-type"]
		mailbox, hasSupport := row["graph-support"]
		migration, hasMigration := row["graph-migration-state"]
		if !hasProtocol && !hasSupport && !hasMigration {
			continue
		}
		if !eligible {
			delete(row, "protocol-type")
			delete(row, "graph-support")
			delete(row, "graph-migration-state")
		} else {
			switch string(protocol) {
			case `"EAS"`, `"EWS"`, `"Graph"`:
			default:
				delete(row, "protocol-type")
			}
			// Apple only documents mailbox classification and EWS-to-Graph
			// migration on macOS. An explicitly non-EWS protocol contradicts
			// mailbox classification; an omitted optional protocol does not.
			if target.OS != "macOS" || (hasProtocol && string(protocol) != `"EWS"`) || !exchangeGraphSupport(mailbox) {
				delete(row, "graph-support")
			}
			delete(row, "graph-migration-state")
			if target.OS == "macOS" && hasMigration {
				value, err := exchangeGraphMigration(migration)
				if err != nil {
					return err
				}
				if value != nil {
					row["graph-migration-state"] = value
				}
			}
		}
		value, err := json.Marshal(row)
		if err != nil {
			return err
		}
		fact.Value = value
	}
	return nil
}

func exchangeGraphSupport(value json.RawMessage) bool {
	switch string(value) {
	case `"unknown"`, `"supported"`, `"unsupported"`:
		return true
	}
	return false
}

func exchangeGraphMigration(value json.RawMessage) (json.RawMessage, error) {
	var reported map[string]json.RawMessage
	if json.Unmarshal(value, &reported) != nil {
		return nil, nil
	}
	migration := map[string]json.RawMessage{}
	for _, dataClass := range []string{"mail", "contacts", "other"} {
		state := reported[dataClass]
		switch string(state) {
		case `"eligible"`, `"converting"`, `"syncing"`, `"migrated"`, `"skipped"`, `"failed"`:
			migration[dataClass] = state
		}
	}
	if len(migration) == 0 {
		return nil, nil
	}
	return json.Marshal(migration)
}
