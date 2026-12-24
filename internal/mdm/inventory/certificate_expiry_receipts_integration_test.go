package inventory

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestCertificateReplacementKeepsPositiveExpiryReceiptUntilWithdrawal(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startCurrentSchema(t)
	enrolmentID := seedCertificateEnrolment(ctx, t, h, "receipt-mac", "macos", "device", true, 8191)
	expires := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	before := expires.Add(-time.Minute)
	data := base64.StdEncoding.EncodeToString(constructedCertificate(t, "Synthetic certificate", expires))
	item := func(key string) json.RawMessage {
		return json.RawMessage(`[{"identifier":"` + key + `","data":"` + data + `"}]`)
	}
	record := func(at time.Time, reports json.RawMessage) {
		t.Helper()
		id := currentReport(ctx, t, h, enrolmentID)
		inTx(ctx, t, h, func(tx pgx.Tx) error {
			return RecordDeclarativeCertificates(ctx, tx, enrolmentID, id, at, reports, true)
		})
	}
	type receipt struct {
		id         uuid.UUID
		observedAt time.Time
		positive   *uuid.UUID
		positiveAt *time.Time
	}
	read := func(key string) receipt {
		t.Helper()
		var got receipt
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT receipt_id, observed_at, last_positive_receipt_id, last_positive_at
 FROM mdm_device_certificate_expiry_receipts WHERE enrolment_id=$1 AND source='declarative' AND item_key=$2`, enrolmentID, key).Scan(&got.id, &got.observedAt, &got.positive, &got.positiveAt); err != nil {
			t.Fatalf("no receipt for %s: %v", key, err)
		}
		return got
	}

	record(before, item("original"))
	first := read("original")
	if first.positive == nil || *first.positive != first.id || first.positiveAt == nil || !first.positiveAt.Equal(before) {
		t.Fatal("pre-expiry observation did not give its own positive receipt")
	}
	record(expires, item("replacement"))
	second := read("replacement")
	if !second.observedAt.Equal(expires) || second.id == first.id || second.positive == nil || *second.positive != first.id || second.positiveAt == nil || !second.positiveAt.Equal(before) {
		t.Fatal("replacement at expiry did not stamp a fresh receipt and carry the preceding positive receipt")
	}

	record(expires, json.RawMessage(`[]`))
	record(expires.Add(time.Minute), item("replacement"))
	third := read("replacement")
	if third.id == second.id || third.positive != nil || third.positiveAt != nil {
		t.Fatal("first observation after withdrawal inherited past positive evidence")
	}
}
