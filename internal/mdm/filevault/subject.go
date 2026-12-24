package filevault

import "github.com/google/uuid"

// AuditSubject is the audit subject every FileVault event for one physical
// device channel uses, so producers outside this package write the same
// subject as ingestion.
func AuditSubject(channelID string) uuid.UUID { return fileVaultDeviceSubject(channelID) }
