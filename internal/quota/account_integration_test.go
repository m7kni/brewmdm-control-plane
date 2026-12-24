package quota

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestAccountControllerRecordsAccountAndOpaqueAddressSendBudgets(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller, err := NewAccountController()
	if err != nil {
		t.Fatalf("NewAccountController: %v", err)
	}

	addressDigest := accountQuotaAddressDigest(t, controller, 0)
	for index := uint64(0); index < controller.policy.SendAddressMaximum; index++ {
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			return controller.AdmitEmailSend(ctx, tx, addressDigest)
		}); err != nil {
			t.Fatalf("address send %d: %v", index, err)
		}
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return controller.AdmitEmailSend(ctx, tx, addressDigest)
	}); !errors.Is(err, ErrExhausted) {
		t.Fatalf("address send ceiling admission = %v, want exhausted", err)
	}

	for index := controller.policy.SendAddressMaximum; index < controller.policy.SendAccountMaximum; index++ {
		digest := accountQuotaAddressDigest(t, controller, index)
		if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			return controller.AdmitEmailSend(ctx, tx, digest)
		}); err != nil {
			t.Fatalf("account send %d: %v", index, err)
		}
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return controller.AdmitEmailSend(ctx, tx, accountQuotaAddressDigest(t, controller, controller.policy.SendAccountMaximum))
	}); !errors.Is(err, ErrExhausted) {
		t.Fatalf("account send ceiling admission = %v, want exhausted", err)
	}

	var accountRows, addressRows int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
		  (SELECT count(*) FROM account_email_send_quota_bucket),
		  (SELECT count(*) FROM address_email_send_quota_buckets)`).Scan(&accountRows, &addressRows); err != nil {
		t.Fatalf("read durable email quota state: %v", err)
	}
	expectedAddressRows := controller.policy.SendAccountMaximum - controller.policy.SendAddressMaximum + 1
	if expectedAddressRows > uint64(math.MaxInt) {
		t.Fatal("generated email quota fixture exceeds the test platform")
	}
	if accountRows != 1 || addressRows != int(expectedAddressRows) { // #nosec G115 -- checked against MaxInt above.
		t.Fatalf("durable email quota rows account/address=%d/%d", accountRows, addressRows)
	}
}

func TestAccountControllerFailsClosedForMalformedAddressDigest(t *testing.T) {
	controller, err := NewAccountController()
	if err != nil {
		t.Fatalf("NewAccountController: %v", err)
	}
	if err := controller.AdmitEmailSend(context.Background(), nil, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("malformed address quota admission = %v, want unavailable", err)
	}
}

func TestDeliveryRoleCanRecordEmailQuotaWithoutBroaderAuthority(t *testing.T) {
	t.Parallel()
	harness := startQuotaSchema(t)
	ctx := context.Background()
	controller, err := NewAccountController()
	if err != nil {
		t.Fatalf("NewAccountController: %v", err)
	}
	deliveryPool := harness.DeliveryPool()
	if err := store.WithTx(ctx, deliveryPool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return controller.AdmitEmailSend(ctx, tx, accountQuotaAddressDigest(t, controller, 0))
	}); err != nil {
		t.Fatalf("delivery role email quota admission: %v", err)
	}
	for _, statement := range []string{
		`DELETE FROM account_email_send_quota_bucket`,
		`UPDATE address_email_send_quota_buckets SET address_digest = address_digest`,
		`SELECT count(*) FROM users`,
	} {
		if _, err := deliveryPool.Exec(ctx, statement); err == nil {
			t.Fatalf("delivery role accepted out-of-scope statement %q", statement)
		}
	}
}

func accountQuotaAddressDigest(t *testing.T, controller *AccountController, value uint64) []byte {
	t.Helper()
	if controller == nil || controller.policy.SendAddressDigestBytes < 8 {
		t.Fatal("generated address digest width cannot encode a unique test key")
	}
	if controller.policy.SendAddressDigestBytes > uint64(math.MaxInt) {
		t.Fatal("generated address digest width exceeds the test platform")
	}
	digest := make([]byte, int(controller.policy.SendAddressDigestBytes)) // #nosec G115 -- checked against MaxInt above.
	binary.BigEndian.PutUint64(digest[len(digest)-8:], value)
	return digest
}
