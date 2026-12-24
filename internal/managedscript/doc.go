// Package managedscript is the control-plane half of administrator scripts on
// Macs (#2938). A script is a library item with immutable revisions. An Owner
// or Admin authors it, approves it, assigns it to device groups with a
// frequency, or runs it now on chosen devices. An Operator only runs a revision
// that is already approved. The signed effective policy (v6) carries the entries a device
// may run, each with an explicit execution context, and the device reports a
// bounded record per run. Nothing here runs a script: remote execution stays in
// the macOS agent's containment coordinator, and a result is evidence, never
// authority.
package managedscript
