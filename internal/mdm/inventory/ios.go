package inventory

import (
	"encoding/json"
	"math"

	mdmplatform "github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

var iosInformationBooleans = []string{
	"IsMDMLostModeEnabled", "IsActivationLockEnabled", "IsMultiUser",
	"IsNetworkTethered", "DataRoamingEnabled", "PersonalHotspotEnabled",
}

// deviceInformationQueries uses only the persisted platform discriminator and
// the generated support rules, including enrollment mode and OS removal floors.
func deviceInformationQueries(target mdmschema.Target, rights int64) ([]string, error) {
	if err := mdmschema.ValidateTarget(target); err != nil {
		return nil, err
	}
	if !mdmplatform.Known(target.Platform) {
		return nil, ErrInvalidRequest
	}
	// DeviceName and the two capacities drive device-group rules (#1570).
	candidates := []string{"Model", "ModelName", "OSVersion", "BuildVersion", "ProductName", "IsSupervised", "DeviceName", "DeviceCapacity", "AvailableDeviceCapacity"}
	if target.Platform == "macos" {
		// AutoSetupAdminAccounts names, by GUID, the administrator MDM created
		// in Setup Assistant; SetAutoAdminPassword can only target that GUID.
		candidates = append(candidates, "IsAppleSilicon", "AutoSetupAdminAccounts")
	} else {
		candidates = append(candidates, iosInformationBooleans...)
		candidates = append(candidates, "ServiceSubscriptions")
	}
	queries := make([]string, 0, len(candidates))
	for _, key := range candidates {
		if networkInformationKey(key) && !mdmschema.AllowsAccessRight(rights, "AllowQueryNetworkInformation") {
			continue
		}
		if mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeviceInformation", "Queries.QueriesItem."+key, target) == nil {
			queries = append(queries, key)
		}
	}
	for _, field := range additionalInformation {
		if mdmschema.AllowsAccessRight(rights, field.right) && informationKeySupported(field.key, target) {
			queries = append(queries, field.key)
		}
	}
	if len(queries) == 0 {
		return nil, ErrInvalidRequest
	}
	return queries, nil
}

// ServiceSubscription preserves missing vs false wire values. No defaults are
// inferred from an absent scalar, and unknown fields never enter the projection.
// The admitted property names/types mirror the generated Apple response schema.
type ServiceSubscription struct {
	CarrierSettingsVersion   *string `json:"CarrierSettingsVersion,omitempty"`
	CurrentCarrierNetwork    *string `json:"CurrentCarrierNetwork,omitempty"`
	CurrentMCC               *string `json:"CurrentMCC,omitempty"`
	CurrentMNC               *string `json:"CurrentMNC,omitempty"`
	ICCID                    *string `json:"ICCID,omitempty"`
	EID                      *string `json:"EID,omitempty"`
	IMEI                     *string `json:"IMEI,omitempty"`
	IsDataPreferred          *bool   `json:"IsDataPreferred,omitempty"`
	IsRoaming                *bool   `json:"IsRoaming,omitempty"`
	IsVoicePreferred         *bool   `json:"IsVoicePreferred,omitempty"`
	Label                    *string `json:"Label,omitempty"`
	LabelID                  *string `json:"LabelID,omitempty"`
	MEID                     *string `json:"MEID,omitempty"`
	PhoneNumber              *string `json:"PhoneNumber,omitempty"`
	Slot                     *string `json:"Slot,omitempty"`
	SubscriberCarrierNetwork *string `json:"SubscriberCarrierNetwork,omitempty"`
}

type ServiceSubscriptionsFact struct {
	SchemaVersion int                   `json:"schemaVersion"`
	State         string                `json:"state"`
	Items         []ServiceSubscription `json:"items"`
}

const subscriptionsPath = "DeviceInformation/QueryResponses/ServiceSubscriptions"

func networkInformationKey(key string) bool {
	switch key {
	case "ServiceSubscriptions", "IsNetworkTethered", "DataRoamingEnabled", "PersonalHotspotEnabled":
		return true
	default:
		return false
	}
}

func projectIOSDeviceInformation(raw []byte, target mdmschema.Target) []Fact {
	var root struct{ QueryResponses map[string]any }
	if plist.Unmarshal(raw, &root) != nil {
		return nil
	}
	values := root.QueryResponses
	facts := make([]Fact, 0, len(deviceInformationKeys)+len(iosInformationBooleans)+1)
	keys := append([]string{}, deviceInformationKeys...)
	keys = append(keys, iosInformationBooleans...)
	for _, key := range keys {
		if !informationKeySupported(key, target) {
			continue
		}
		value, present := values[key]
		if !present {
			continue
		}
		switch key {
		case "Model", "ModelName", "OSVersion", "BuildVersion", "ProductName", "DeviceName":
			v, ok := value.(string)
			if ok && len(v) <= maxScalarBytes {
				facts = append(facts, Fact{Path: "DeviceInformation/QueryResponses/" + key, Value: v})
			}
		case "DeviceCapacity", "AvailableDeviceCapacity":
			// Base-10 gigabytes, as Apple reports them.
			if v, ok := value.(float64); ok && v >= 0 && !math.IsInf(v, 0) {
				facts = append(facts, Fact{Path: "DeviceInformation/QueryResponses/" + key, Value: v})
			}
		default:
			v, ok := value.(bool)
			if ok {
				facts = append(facts, Fact{Path: "DeviceInformation/QueryResponses/" + key, Value: v})
			}
		}
	}
	if value, present := values["ServiceSubscriptions"]; present && informationKeySupported("ServiceSubscriptions", target) {
		facts = append(facts, Fact{Path: subscriptionsPath, Value: projectSubscriptions(value, target)})
	}
	return facts
}

func informationKeySupported(key string, target mdmschema.Target) bool {
	return mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeviceInformation", "Queries.QueriesItem."+key, target) == nil &&
		mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeviceInformation", "response.QueryResponses."+key, target) == nil
}

func projectSubscriptions(value any, target mdmschema.Target) ServiceSubscriptionsFact {
	invalid := ServiceSubscriptionsFact{SchemaVersion: 1, State: "invalid", Items: nil}
	items, ok := value.([]any)
	if !ok {
		return invalid
	}
	fact := ServiceSubscriptionsFact{SchemaVersion: 1, State: "reported", Items: make([]ServiceSubscription, 0, len(items))}
	for _, item := range items {
		record, ok := item.(map[string]any)
		if !ok {
			return invalid
		}
		subscription := ServiceSubscription{}
		stringFields := map[string]**string{
			"CarrierSettingsVersion": &subscription.CarrierSettingsVersion, "CurrentCarrierNetwork": &subscription.CurrentCarrierNetwork,
			"CurrentMCC": &subscription.CurrentMCC, "CurrentMNC": &subscription.CurrentMNC, "ICCID": &subscription.ICCID, "EID": &subscription.EID,
			"IMEI": &subscription.IMEI, "Label": &subscription.Label, "LabelID": &subscription.LabelID, "MEID": &subscription.MEID,
			"PhoneNumber": &subscription.PhoneNumber, "Slot": &subscription.Slot, "SubscriberCarrierNetwork": &subscription.SubscriberCarrierNetwork,
		}
		for key, dest := range stringFields {
			value, present := record[key]
			if !present {
				continue
			}
			if !subscriptionKeySupported(key, target) {
				return invalid
			}
			v, ok := value.(string)
			if !ok || len(v) > maxScalarBytes {
				return invalid
			}
			*dest = &v
		}
		for key, dest := range map[string]**bool{"IsDataPreferred": &subscription.IsDataPreferred, "IsRoaming": &subscription.IsRoaming, "IsVoicePreferred": &subscription.IsVoicePreferred} {
			value, present := record[key]
			if !present {
				continue
			}
			if !subscriptionKeySupported(key, target) {
				return invalid
			}
			v, ok := value.(bool)
			if !ok {
				return invalid
			}
			*dest = &v
		}
		fact.Items = append(fact.Items, subscription)
	}
	// Bound the durable typed value as well as individual fields and item count.
	encoded, err := json.Marshal(fact)
	if err != nil || len(encoded) > 1<<20 {
		return invalid
	}
	return fact
}

func subscriptionKeySupported(key string, target mdmschema.Target) bool {
	return mdmschema.ValidateKey(mdmschema.FamilyCommand, "DeviceInformation", "response.QueryResponses.ServiceSubscriptions.ServiceSubscriptionProperty."+key, target) == nil
}
