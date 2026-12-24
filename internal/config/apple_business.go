package config

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// loadAppleBusinessCustody reads only the deployment mount. The service and
// key version are saved together in Settings and loaded by the serving process.
func loadAppleBusinessCustody(lookup LookupEnv) (string, error) {
	const key = "BREWMDM_APPLE_BUSINESS_CUSTODY_DIR"
	dir, set := lookup(key)
	if set && (!filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" || strings.ContainsAny(dir, "\r\n\t\x00")) {
		return "", invalid(key, obs.CauseConfigPath, errors.New(key+" must name a canonical non-root absolute directory"))
	}
	return dir, nil
}
