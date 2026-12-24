package rotation

// RequestScheduled exposes the server requester to this package's tests only.
var RequestScheduled = requestScheduled

// PruneAlarms and PruneDeviceAlarms expose retention to real-database proofs.
var PruneAlarms = pruneAlarms
var PruneDeviceAlarms = pruneDeviceAlarms

// RetentionWindow and RetentionScanRows expose the bounded retention window
// to plan proofs.
var RetentionWindow = retentionWindow
var RetentionScanRows = retentionScanRows
var AdvanceRetentionCursor = advanceRetentionCursor
