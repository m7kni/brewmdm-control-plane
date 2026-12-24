//go:build !console_bundle

package webui

import "embed"

// embedded is empty: a clean checkout compiles without a built console, and Handler refuses it.
var embedded embed.FS
