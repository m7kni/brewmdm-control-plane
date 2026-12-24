//go:build !labcapture

package capture

// labBuild is a constant, so nothing at run time can turn capture on (#1694).
const labBuild = false
