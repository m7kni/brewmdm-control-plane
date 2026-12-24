//go:build console_bundle

package webui

import "embed"

// embedded is the built console. With this tag a missing or empty dist fails the compile.
//
//go:embed all:dist
var embedded embed.FS
