package mirrormaterializer

import (
	"bytes"
	"encoding/json"
	"io"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
)

type claimDocument struct {
	JobID              string    `json:"materialisationJobId"`
	JobDigest          string    `json:"materialisationJobDigest"`
	AssignmentID       string    `json:"assignmentId"`
	AssignmentRevision uint64    `json:"assignmentRevision"`
	AssignmentDigest   string    `json:"assignmentDigest"`
	PlanID             string    `json:"materialisationPlanId"`
	PlanDigest         string    `json:"materialisationPlanDigest"`
	FormulaName        string    `json:"formulaName"`
	BottleTag          string    `json:"bottleTag"`
	UpstreamURL        string    `json:"upstreamUrl"`
	ArtefactSHA256     string    `json:"artefactSha256"`
	MirrorURL          string    `json:"mirrorUrl"`
	ValidUntil         time.Time `json:"validUntil"`
	LeaseID            string    `json:"claimLeaseId"`
	LeaseGeneration    uint64    `json:"claimLeaseGeneration"`
	LeaseExpiresAt     time.Time `json:"claimLeaseExpiresAt"`
}

func (c claimDocument) claim() mirrormaterialization.MaterialisationJobClaim {
	return mirrormaterialization.MaterialisationJobClaim{
		Job: mirrormaterialization.MaterialisationJob{ID: c.JobID, Digest: c.JobDigest, ValidUntil: c.ValidUntil,
			MaterialisationJobInput: mirrormaterialization.MaterialisationJobInput{AssignmentID: c.AssignmentID, AssignmentRevision: c.AssignmentRevision,
				AssignmentDigest: c.AssignmentDigest, MaterialisationPlanID: c.PlanID, MaterialisationDigest: c.PlanDigest,
				FormulaName: c.FormulaName, BottleTag: c.BottleTag, UpstreamURL: c.UpstreamURL, ArtefactSHA256: c.ArtefactSHA256, MirrorURL: c.MirrorURL}},
		LeaseID: c.LeaseID, LeaseGeneration: c.LeaseGeneration, LeaseExpiresAt: c.LeaseExpiresAt,
	}
}

func decodeClaim(raw []byte, target *claimDocument) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return errRefused
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] || !claimField(key) {
			return errRefused
		}
		seen[key] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return errRefused
		}
	}
	if last, err := decoder.Token(); err != nil || last != json.Delim('}') || len(seen) != 16 {
		return errRefused
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errRefused
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return errRefused
	}
	return nil
}

func claimField(key string) bool {
	switch key {
	case "materialisationJobId", "materialisationJobDigest", "assignmentId", "assignmentRevision", "assignmentDigest",
		"materialisationPlanId", "materialisationPlanDigest", "formulaName", "bottleTag", "upstreamUrl", "artefactSha256",
		"mirrorUrl", "validUntil", "claimLeaseId", "claimLeaseGeneration", "claimLeaseExpiresAt":
		return true
	default:
		return false
	}
}

type receiptDocument struct {
	RecordID        string `json:"materialisationRecordId"`
	ReceiptID       string `json:"receiptId"`
	JobID           string `json:"materialisationJobId"`
	JobDigest       string `json:"materialisationJobDigest"`
	LeaseID         string `json:"claimLeaseId"`
	LeaseGeneration uint64 `json:"claimLeaseGeneration"`
	PlanID          string `json:"materialisationPlanId"`
	PlanDigest      string `json:"materialisationPlanDigest"`
	FormulaName     string `json:"formulaName"`
	BottleTag       string `json:"bottleTag"`
	ArtefactSHA256  string `json:"artefactSha256"`
	MirrorURL       string `json:"mirrorUrl"`
	UpstreamURL     string `json:"upstreamUrl"`
	UpstreamSHA256  string `json:"upstreamArtefactSha256"`
	ServedURL       string `json:"servedUrl"`
	ServedSHA256    string `json:"servedArtefactSha256"`
}
