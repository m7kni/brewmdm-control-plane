// Package enrolmentlife owns audited, request-time profile issuance and terminal
// server-side retirement. Retirement does not revoke certificates or unenrol a device.
package enrolmentlife

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

var (
	ErrForbidden   = errors.New("MDM enrolment lifecycle forbidden")
	ErrConflict    = errors.New("MDM enrolment lifecycle conflict")
	ErrUnavailable = errors.New("MDM enrolment lifecycle unavailable")
)

const MaxProfileBytes = 1 << 20

type IssueRequest struct {
	OwnerUserID, SessionID                uuid.UUID
	IdempotencyDigest, RequestFingerprint [32]byte
	// Platform names the downloadable profile: macOS, or iOS for iPhone and
	// iPad. Issue binds it into the stored request fingerprint, so a replay
	// naming another platform is a conflict. Retirement ignores it.
	Platform enrol.Platform
	// ReceiptOnly lets retirement and release recover an existing receipt
	// without applying a new operation when the request never committed.
	ReceiptOnly bool
}
type RetirementRequest struct {
	IssueRequest
	EnrolmentID uuid.UUID
	// Guard, when set, makes Retire re-prove inside its own transaction, under
	// the device-channel lock, that the target is still retirable for the
	// reason the caller is acting on. Nil keeps the unconditional retirement.
	Guard *InactivityGuard
}
type IssueReceipt struct {
	IssuanceID          uuid.UUID `json:"issuanceId"`
	IssuedByOwnerUserID uuid.UUID `json:"issuedByOwnerUserId"`
	IssuedAt            time.Time `json:"issuedAt"`
	ExpiresAt           time.Time `json:"expiresAt"`
	ProfileUUID         uuid.UUID `json:"profileUuid"`
	MDMUUID             uuid.UUID `json:"mdmUuid"`
	SCEPUUID            uuid.UUID `json:"scepUuid"`
	ProfileSHA256       string    `json:"profileSha256"`
	AccessRights        int       `json:"accessRights"`
}
type IssueResult struct {
	SchemaVersion int            `json:"schemaVersion"`
	Delivery      string         `json:"delivery"`
	Platform      enrol.Platform `json:"platform"`
	Receipt       IssueReceipt   `json:"receipt"`
	Profile       []byte         `json:"profile"`
}
type RetirementReceipt struct {
	RetirementID         uuid.UUID   `json:"retirementId"`
	RetiredByOwnerUserID uuid.UUID   `json:"retiredByOwnerUserId"`
	RetiredAt            time.Time   `json:"retiredAt"`
	TargetEnrolmentID    uuid.UUID   `json:"targetEnrolmentId"`
	EnrolmentIDs         []uuid.UUID `json:"enrolmentIds"`
	PublicState          string      `json:"publicState"`
	IdentityDisposition  string      `json:"identityDisposition"`
	IdentityCount        int         `json:"identityCount"`
	LineageCount         int         `json:"lineageCount"`
	ParkedCommandCount   int64       `json:"parkedCommandCount"`
}

func (r IssueReceipt) Valid() bool {
	digest, err := hex.DecodeString(r.ProfileSHA256)
	return r.IssuanceID != uuid.Nil && r.IssuedByOwnerUserID != uuid.Nil && r.ProfileUUID != uuid.Nil && r.MDMUUID != uuid.Nil && r.SCEPUUID != uuid.Nil && r.ProfileUUID != r.MDMUUID && r.MDMUUID != r.SCEPUUID && r.ProfileUUID != r.SCEPUUID && r.AccessRights == 8191 && !r.IssuedAt.IsZero() && r.ExpiresAt.Equal(r.IssuedAt.Add(15*time.Minute)) && err == nil && len(digest) == 32 && hex.EncodeToString(digest) == r.ProfileSHA256
}
func (r IssueResult) Valid() bool {
	if r.SchemaVersion != 1 || !r.Platform.Valid() || !r.Receipt.Valid() {
		return false
	}
	if r.Delivery == "not-reissued" {
		return r.Profile == nil
	}
	digest := sha256.Sum256(r.Profile)
	return r.Delivery == "issued" && len(r.Profile) > 0 && len(r.Profile) <= MaxProfileBytes && hex.EncodeToString(digest[:]) == r.Receipt.ProfileSHA256
}
func (r RetirementReceipt) Valid() bool {
	if r.RetirementID == uuid.Nil || r.RetiredByOwnerUserID == uuid.Nil || r.TargetEnrolmentID == uuid.Nil || r.RetiredAt.IsZero() || r.PublicState != "retired" || r.IdentityDisposition != "retired-enrolment-denied" || r.IdentityCount < 1 || r.IdentityCount > 4096 || r.LineageCount < 1 || r.LineageCount > 4096 || r.ParkedCommandCount < 0 || len(r.EnrolmentIDs) < 1 || len(r.EnrolmentIDs) > 1024 {
		return false
	}
	found := false
	previous := ""
	for _, id := range r.EnrolmentIDs {
		if id == uuid.Nil || id.String() <= previous {
			return false
		}
		previous = id.String()
		found = found || id == r.TargetEnrolmentID
	}
	return found
}
func Digests(key string, target *uuid.UUID) ([32]byte, [32]byte) {
	domain, body := "brewmdm.mdm-profile-issue", "{}"
	if target != nil {
		domain, body = "brewmdm.mdm-enrolment-retire", target.String()
	}
	return sha256.Sum256([]byte(domain + ".idempotency/v1\x00" + key)), sha256.Sum256([]byte(domain + ".request/v1\x00" + body))
}

// platformFingerprint binds the named platform into the caller's request
// fingerprint inside the service, whatever the caller computed.
func platformFingerprint(fingerprint [32]byte, platform enrol.Platform) [32]byte {
	return sha256.Sum256([]byte("brewmdm.mdm-profile-issue.platform/v1\x00" + string(fingerprint[:]) + "\x00" + string(platform)))
}
func sortIDs(ids []uuid.UUID) {
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
}
