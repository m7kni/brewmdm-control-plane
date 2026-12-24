package schema

import "strconv"

const appSettingsType = "com.apple.configuration.app.settings"

// ValidateAppSettings validates the actual JSON wire shape, including the flat
// binary rules used in Apple's examples. BinaryIdentifier in generated support
// metadata is a schema node, not an extra wrapper on the wire. This validates
// authoring only; it makes no claim about protected executables or device
// matching. A refusal of the payload itself is a *PayloadError.
func ValidateAppSettings(payload map[string]any, target Target) error {
	if err := Validate(FamilyDeclaration, appSettingsType, target); err != nil {
		return err
	}
	return validateAppSettingsObject(payload, "", target)
}

func validateAppSettingsObject(object map[string]any, path string, target Target) error {
	// Sorted, so a payload with several faults always names the same one.
	for _, key := range sortedKeys(object) {
		value := object[key]
		child := joinKeyPath(path, key)
		refuse := func(reason string) error {
			return &PayloadError{Path: child, KeyPath: child, Reason: reason}
		}
		if err := ValidateKey(FamilyDeclaration, appSettingsType, child, target); err != nil {
			return err
		}
		switch child {
		case "Allowed", "Privacy":
			object, ok := value.(map[string]any)
			if !ok || object == nil {
				return refuse(PayloadValueType)
			}
			if err := validateAppSettingsObject(object, child, target); err != nil {
				return err
			}
		case "Allowed.AllowedApps", "Allowed.DeniedApps":
			// Apple's schema names the element AppIdentifier, but the wire value
			// is a plain array of bundle-ID strings. An iOS 27 iPhone rejects
			// dictionaries here ("application.blockedApplications is invalid").
			items, ok := value.([]any)
			if !ok {
				return refuse(PayloadValueType)
			}
			element := child + ".AppIdentifier"
			if err := ValidateKey(FamilyDeclaration, appSettingsType, element, target); err != nil {
				return err
			}
			for index, item := range items {
				itemPath := child + "." + strconv.Itoa(index)
				text, ok := item.(string)
				if !ok {
					return &PayloadError{Path: element, KeyPath: itemPath, Reason: PayloadValueType}
				}
				if text == "" {
					return &PayloadError{Path: element, KeyPath: itemPath, Reason: PayloadValueRefused}
				}
			}
		case "Allowed.AllowedBinaries", "Allowed.DeniedBinaries":
			items, ok := value.([]any)
			if !ok {
				return refuse(PayloadValueType)
			}
			for index, item := range items {
				itemPath := child + "." + strconv.Itoa(index)
				rule, ok := item.(map[string]any)
				if !ok || rule == nil {
					return &PayloadError{Path: child + ".BinaryIdentifier", KeyPath: itemPath, Reason: PayloadValueType}
				}
				if err := validateAppSettingsRule(rule, child, itemPath, target); err != nil {
					return err
				}
			}
		case "Allowed.AlwaysAllowManagedApps":
			if _, ok := value.(bool); !ok {
				return refuse(PayloadValueType)
			}
		case "Privacy.PermissionDefaults":
			defaults, ok := value.(map[string]any)
			if !ok || defaults == nil {
				return refuse(PayloadValueType)
			}
			for _, identifier := range sortedKeys(defaults) {
				permissions, ok := defaults[identifier].(map[string]any)
				if !ok || permissions == nil {
					return &PayloadError{Path: child + ".ANY", KeyPath: child + "." + identifier, Reason: PayloadValueType}
				}
				if identifier == "" {
					return refuse(PayloadValueRefused)
				}
				if err := validateAppSettingsPermissions(permissions, child+"."+identifier, target); err != nil {
					return err
				}
			}
		default:
			return refuse(PayloadKeyUnknown)
		}
	}
	return nil
}

// validateAppSettingsRule judges one binary rule. path is the rule list, keyPath
// the rule's own place in the payload.
func validateAppSettingsRule(rule map[string]any, path, keyPath string, target Target) error {
	metadata := path + ".BinaryIdentifier"
	for _, key := range sortedKeys(rule) {
		refuse := func(reason string) error {
			return &PayloadError{Path: metadata + "." + key, KeyPath: keyPath + "." + key, Reason: reason}
		}
		if err := ValidateKey(FamilyDeclaration, appSettingsType, metadata+"."+key, target); err != nil {
			return err
		}
		text, ok := rule[key].(string)
		if !ok {
			return refuse(PayloadValueType)
		}
		if text == "" || key == "CDHash" && len(text) != 40 ||
			key == "SigningState" && !contains([]string{"All", "TestFlight", "DeveloperID", "Enterprise", "AppStore", "Apple"}, text) {
			return refuse(PayloadValueRefused)
		}
	}
	_, hash := rule["CDHash"]
	_, team := rule["TeamID"]
	_, signing := rule["SigningID"]
	if !hash && !team && (path != "Allowed.DeniedBinaries" || !signing) {
		// Apple asks for CDHash or TeamID (or SigningID in a deny rule).
		return &PayloadError{Path: metadata + ".TeamID", KeyPath: keyPath + ".TeamID", Reason: PayloadCondition}
	}
	return nil
}

func validateAppSettingsPermissions(permissions map[string]any, keyPath string, target Target) error {
	const metadata = "Privacy.PermissionDefaults.ANY"
	if _, ok := permissions["OrganizationJustification"]; !ok {
		return &PayloadError{Path: metadata + ".OrganizationJustification", KeyPath: keyPath + ".OrganizationJustification", Reason: PayloadKeyRequired}
	}
	for _, key := range sortedKeys(permissions) {
		refuse := func(reason string) error {
			return &PayloadError{Path: metadata + "." + key, KeyPath: keyPath + "." + key, Reason: reason}
		}
		if err := ValidateKey(FamilyDeclaration, appSettingsType, metadata+"."+key, target); err != nil {
			return err
		}
		text, ok := permissions[key].(string)
		if !ok {
			return refuse(PayloadValueType)
		}
		if key == "OrganizationJustification" {
			continue
		}
		values := []string{"None", "Allow"}
		switch key {
		case "Location":
			values = []string{"None", "WhileUsing", "Always"}
		case "LocationAccuracy":
			values = []string{"None", "Approximate", "Precise"}
		}
		if !contains(values, text) {
			return refuse(PayloadValueRefused)
		}
	}
	return nil
}
