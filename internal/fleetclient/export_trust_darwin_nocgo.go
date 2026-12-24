//go:build darwin && !cgo

package fleetclient

import (
	"io/fs"
	"os"
)

// Darwin ACL evaluation needs the native ACL API. Fail closed when a binary
// was built without it; reads and remote operations remain available.
func trustedExportDirectory(*os.Root, fs.FileInfo) bool { return false }
