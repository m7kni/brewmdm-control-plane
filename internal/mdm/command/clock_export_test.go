package command

import "time"

// SetQueueClockForTest exposes only the process clock to external integration
// tests that compose the real queue with a custody owner importing this package.
func SetQueueClockForTest(queue *PostgresQueue, now func() time.Time) { queue.now = now }

// SyntheticFileVaultCMSForTest reuses the real-encryption fixture generator.
var SyntheticFileVaultCMSForTest = commandSyntheticCMS
