package observation

import (
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applist"
)

// What a Mac's own catalogue is told about an offered app, as the managed
// catalogue v4 contract names it.
const (
	StateNotInstalled    = "not-installed"
	StateUpToDate        = "up-to-date"       // the offered version or a newer one
	StateUpdateAvailable = "update-available" // an older version, or one that may be older
	StateInstalled       = "installed"        // a version that cannot be placed against the offered one
	StateUnknown         = "unknown"          // no fresh inventory answers
)

// DisplayVersion is a version from Observe as a person may read it: empty when
// it stands for no known build.
func DisplayVersion(version string) string {
	if strings.HasSuffix(version, buildUnseen) {
		return ""
	}
	return version
}

// ObserveStoreApp reads the install state of one App Store app of the list, and
// its short version when the Mac gives a single one of at most maxVersionBytes.
// Only Apple's HasUpdateAvailable places the version. Apple sends it for some
// apps only, so an app without it is installed, never up to date.
func (list InstalledList) ObserveStoreApp(bundle string, maxVersionBytes int) (state, version string) {
	if !list.readable {
		return StateUnknown, ""
	}
	state = StateNotInstalled
	found, unclear := false, false
	for _, element := range list.items {
		application, identifier, refusal := installedRow(element)
		if application == nil {
			return StateUnknown, ""
		}
		if refusal != "" {
			unclear = true
			continue
		}
		if identifier != bundle {
			continue
		}
		if !applist.Settled(application) {
			return StateUnknown, ""
		}
		row := StateInstalled
		if update, sent := application["HasUpdateAvailable"].(bool); sent && update {
			row = StateUpdateAvailable
		} else if sent {
			row = StateUpToDate
		}
		short, _ := application["ShortVersion"].(string)
		if len(short) > maxVersionBytes {
			short = ""
		}
		// Two copies that differ place nothing.
		if found && row != state {
			row = StateInstalled
		}
		if found && short != version {
			short = ""
		}
		found, state, version = true, row, short
	}
	if !found && unclear {
		// A row that names no app could be this one.
		return StateUnknown, ""
	}
	return state, version
}
