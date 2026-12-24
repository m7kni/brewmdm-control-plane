package profiles

// Wire paths alone cannot distinguish the two page array levels from arrays of
// arbitrary shape. Validate those containers on the already depth-bounded
// parsed plist. Generated schema validation still checks target eligibility.
func validHomeScreenLayout(value plistValue) bool {
	pages, ok := value.dict["Pages"]
	if !ok || !validHomeScreenPages(pages) {
		return false
	}
	if dock, ok := value.dict["Dock"]; ok && !validHomeScreenIcons(dock) {
		return false
	}
	return true
}

func validHomeScreenPages(pages plistValue) bool {
	if pages.kind != "array" {
		return false
	}
	for _, page := range pages.array {
		if !validHomeScreenIcons(page) {
			return false
		}
	}
	return true
}

func validHomeScreenIcons(icons plistValue) bool {
	if icons.kind != "array" {
		return false
	}
	for _, icon := range icons.array {
		if icon.kind != "dict" {
			return false
		}
		kind, _ := stringField(icon, "Type")
		switch kind {
		case "Application":
			if id, ok := stringField(icon, "BundleID"); !ok || id == "" {
				return false
			}
		case "WebClip":
			if url, ok := stringField(icon, "URL"); !ok || url == "" {
				return false
			}
		case "Folder":
			// The published example includes a folder without Pages.
		default:
			return false
		}
		if name, ok := icon.dict["DisplayName"]; ok && name.kind != "string" {
			return false
		}
		if pages, ok := icon.dict["Pages"]; ok && (kind != "Folder" || !validHomeScreenPages(pages)) {
			return false
		}
	}
	return true
}
