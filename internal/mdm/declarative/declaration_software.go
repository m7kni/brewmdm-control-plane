package declarative

import "encoding/json"

const backgroundTasksType = "com.apple.configuration.services.background-tasks"

// carriesSoftware reports whether a declaration can put new software, or an
// administrator's own code, on a Mac. Saving one needs software.manage; every
// other declaration type needs operations.create.
//
//   - A background task names programs and launchd jobs, which can run as root.
//   - A data asset holds those files. It is judged by type, not by content or
//     by what refers to it now: a stored asset can be named by a later task,
//     and its file can be replaced under a task that already runs.
//   - A package, or a managed app that names a manifest, installs whatever its
//     address serves. A managed app from the App Store does not.
//
// A save cannot change a stored declaration's type, so the request's type is
// the declaration's.
func carriesSoftware(declarationType string, payload []byte) bool {
	switch declarationType {
	case backgroundTasksType, dataAssetType, optionalPackageType:
		return true
	case managedAppDeclarationType:
		var app map[string]json.RawMessage
		if json.Unmarshal(payload, &app) != nil {
			return true
		}
		_, manifest := app["ManifestURL"]
		return manifest
	default:
		return false
	}
}
