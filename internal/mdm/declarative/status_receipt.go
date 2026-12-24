package declarative

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// StatusReceipt is a transaction-local first-receipt witness, not an ingest
// cursor or a reconstructible view of stored JSONB. Its zero value is unusable.
// All authority-bearing state is private; observers receive only read methods.
type StatusReceipt struct {
	tx             pgx.Tx
	scope          *mdmboundary.TargetMutationScope
	enrolment      uuid.UUID
	channel        string
	generation     uuid.UUID
	report         uuid.UUID
	firstReceived  time.Time
	digest         [sha256.Size]byte
	classification string
	eligible       bool
	declarations   map[string][]statusDeclarationEntry
}

type statusDeclarationEntry struct {
	Identifier string `json:"identifier"`
	Token      string `json:"server-token"`
	Active     bool   `json:"active"`
	Valid      string `json:"valid"`
	Reasons    []struct {
		Code string `json:"code"`
	} `json:"reasons"`
}

func (receipt *StatusReceipt) ReportID() uuid.UUID                 { return receipt.report }
func (receipt *StatusReceipt) DeviceChannelID() string             { return receipt.channel }
func (receipt *StatusReceipt) AuthenticationGeneration() uuid.UUID { return receipt.generation }
func (receipt *StatusReceipt) FirstReceivedAt() time.Time          { return receipt.firstReceived }
func (receipt *StatusReceipt) ReportDigest() [sha256.Size]byte     { return receipt.digest }
func (receipt *StatusReceipt) Classification() string              { return receipt.classification }

// EligibleFor requires the exact transaction/scope supplied to the observer.
// It does not prove phase causality: the consumer must also lock/revalidate the
// exact pending phase and witness and consume its unique edge in this tx.
func (receipt *StatusReceipt) EligibleFor(tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID) bool {
	return receipt != nil && receipt.eligible && receipt.classification == "new-content" &&
		receipt.tx == tx && receipt.scope == scope && receipt.enrolment == enrolment &&
		receipt.generation != uuid.Nil && scope.Require(tx, []uuid.UUID{enrolment}) == nil
}

func (receipt *StatusReceipt) DeclarationAbsent(tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID, category, identifier string) bool {
	if !receipt.EligibleFor(tx, scope, enrolment) || identifier == "" {
		return false
	}
	entries, complete := receipt.declarations[category]
	if !complete {
		return false
	}
	for _, entry := range entries {
		if entry.Identifier == identifier {
			return false
		}
	}
	return true
}

func newStatusReceipt(tx pgx.Tx, scope *mdmboundary.TargetMutationScope, input statusIngestion, row mdmdb.InsertMDMDeclarationStatusFirstReportRow, classification string) (*StatusReceipt, error) {
	if err := scope.Require(tx, []uuid.UUID{input.request.EnrolmentID}); err != nil {
		return nil, err
	}
	if !row.ID.Valid || uuid.UUID(row.ID.Bytes) == uuid.Nil || !row.EnrolmentID.Valid || uuid.UUID(row.EnrolmentID.Bytes) != input.request.EnrolmentID || !row.ReceivedAt.Valid || row.ReceivedAt.InfinityModifier != 0 || len(row.ReportDigest) != sha256.Size {
		return nil, errors.New("invalid C2 report producer witness")
	}
	receipt := &StatusReceipt{tx: tx, scope: scope, enrolment: input.request.EnrolmentID, channel: input.request.Channel.DeviceChannelID,
		report: uuid.UUID(row.ID.Bytes), firstReceived: row.ReceivedAt.Time, classification: classification}
	if row.AuthenticationGeneration.Valid {
		receipt.generation = uuid.UUID(row.AuthenticationGeneration.Bytes)
	}
	copy(receipt.digest[:], row.ReportDigest)
	return receipt, nil
}

// Called ONLY after the report INSERT returned a new row, or after this
// transaction restored a pruned report's body, and after all global projections
// have supplied their dropped disposition. No upsert and no read of a previous
// certificate can upgrade a conflicting/historical report: a restored one keeps
// its historical classification, which EligibleFor refuses.
func recordC2FirstReceiptTx(ctx context.Context, queries *mdmdb.Queries, input statusIngestion, row mdmdb.InsertMDMDeclarationStatusFirstReportRow, receipt *StatusReceipt, typedDropped int) error {
	disposition := input.wire.disposition
	if input.projection.DroppedTally != 0 || typedDropped != 0 {
		disposition = "dropped-projection"
	}
	if !row.AuthenticationGeneration.Valid || receipt.generation == uuid.Nil || !input.request.RequireIssuedIdentity {
		disposition = "unattributed"
	}
	if input.request.Channel.Type != "device" || input.request.Channel.UserChannelID != "" {
		disposition = "unsupported-channel"
	}
	var declarations []byte
	if disposition == "complete" {
		declarations = append([]byte(nil), input.wire.declarations...)
		if err := json.Unmarshal(declarations, &receipt.declarations); err != nil {
			return errors.New("invalid C2 inspected declaration evidence")
		}
	}
	signer := sha256.Sum256(input.request.SignerCertificateDER)
	if err := queries.InsertMDMC2StatusFirstReceipt(ctx, mdmdb.InsertMDMC2StatusFirstReceiptParams{
		ReportID: row.ID, EnrolmentID: row.EnrolmentID, DeviceChannelID: receipt.channel, AuthenticationGeneration: row.AuthenticationGeneration,
		ReportDigest: row.ReportDigest, FirstReceivedAt: row.ReceivedAt, SignerSha256: signer[:], WireSha256: input.wireDigest[:], CanonicalSha256: input.canonicalHash[:],
		ParserVersion: statusWireVersion, WireDisposition: input.wire.disposition, DroppedTally: int64(input.projection.DroppedTally + typedDropped), Disposition: disposition, Declarations: declarations,
	}); err != nil {
		return err
	}
	receipt.eligible = disposition == "complete"
	return nil
}
