// Package migrations embeds the immutable forward steps and prior schema snapshots.
package migrations

import "embed"

//go:embed *.sql snapshots/*.sql.gz
var Files embed.FS
