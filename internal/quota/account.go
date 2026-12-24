package quota

import (
	"context"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	limits "github.com/m7kni/brewmdm-protocol/go/email"
)

var ErrInvalidAccountPolicy = errors.New("account quota policy is invalid")

// AccountPolicy is the generated email-limits projection used for whole
// account admission. It intentionally has no product defaults so tests can
// exercise the database boundary without copying production bounds.
type AccountPolicy struct {
	SendAddressMaximum     uint64
	SendAddressWindow      time.Duration
	SendAccountMaximum     uint64
	SendAccountWindow      time.Duration
	SendAddressDigestBytes uint64
}

// AccountController enforces whole-account ceilings inside the caller's
// transaction. The caller performs the state-changing insert before commit,
// keeping the advisory lock and count check in one atomic boundary.
type AccountController struct {
	policy AccountPolicy
}

// NewAccountController is the only production constructor. Every product
// bound originates in the generated email-limits binding.
func NewAccountController() (*AccountController, error) {
	policy, ok := protocolAccountPolicy()
	if !ok {
		return nil, ErrInvalidAccountPolicy
	}
	return newAccountController(policy)
}

func newAccountController(policy AccountPolicy) (*AccountController, error) {
	if !validAccountPolicy(policy) {
		return nil, ErrInvalidAccountPolicy
	}
	return &AccountController{policy: policy}, nil
}

// AdmitEmailSend records one send against both the whole account and the
// recipient address. addressDigest is an opaque keyed canonical-address
// digest; this package neither receives nor persists an address presentation.
func (controller *AccountController) AdmitEmailSend(ctx context.Context, tx pgx.Tx, addressDigest []byte) error {
	if controller == nil || tx == nil || !validAccountPolicy(controller.policy) || uint64(len(addressDigest)) != controller.policy.SendAddressDigestBytes {
		return ErrUnavailable
	}
	if err := lockAccountQuota(ctx, tx, "account-email-sends"); err != nil {
		return ErrUnavailable
	}
	if err := lockAccountQuota(ctx, tx, "address-email-sends:"+hex.EncodeToString(addressDigest)); err != nil {
		return ErrUnavailable
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil || now.IsZero() {
		return ErrUnavailable
	}
	if err := admitAccountEmailSend(ctx, tx, now, controller.policy); err != nil {
		return err
	}
	if err := admitAddressEmailSend(ctx, tx, now, controller.policy, addressDigest); err != nil {
		return err
	}
	return nil
}

func protocolAccountPolicy() (AccountPolicy, bool) {
	addressMaximum, ok := positiveInt64(limits.EmailV1SendAddressMaximum)
	if !ok {
		return AccountPolicy{}, false
	}
	addressWindow, ok := positiveSeconds(limits.EmailV1SendAddressWindowSeconds)
	if !ok {
		return AccountPolicy{}, false
	}
	accountMaximum, ok := positiveInt64(limits.EmailV1SendAccountMaximum)
	if !ok {
		return AccountPolicy{}, false
	}
	accountWindow, ok := positiveSeconds(limits.EmailV1SendAccountWindowSeconds)
	if !ok {
		return AccountPolicy{}, false
	}
	digestBytes, ok := positiveInt64(limits.EmailV1SendAddressDigestBytes)
	if !ok {
		return AccountPolicy{}, false
	}
	return AccountPolicy{
		SendAddressMaximum: addressMaximum, SendAddressWindow: addressWindow,
		SendAccountMaximum: accountMaximum, SendAccountWindow: accountWindow,
		SendAddressDigestBytes: digestBytes,
	}, true
}

func validAccountPolicy(policy AccountPolicy) bool {
	return policy.SendAddressMaximum > 0 && policy.SendAddressWindow > 0 &&
		policy.SendAccountMaximum > 0 && policy.SendAccountWindow > 0 &&
		policy.SendAddressDigestBytes > 0 && policy.SendAddressDigestBytes <= uint64(math.MaxInt)
}

func positiveInt64(value uint64) (uint64, bool) {
	return value, value > 0 && value <= uint64(math.MaxInt64)
}

func positiveSeconds(value uint64) (time.Duration, bool) {
	if value == 0 || value > uint64(math.MaxInt64/int64(time.Second)) {
		return 0, false
	}
	return time.Duration(value) * time.Second, true // #nosec G115 -- MaxInt64 quotient bounds the conversion.
}

func lockAccountQuota(ctx context.Context, tx pgx.Tx, name string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, name)
	return err
}

func admitAccountEmailSend(ctx context.Context, tx pgx.Tx, now time.Time, policy AccountPolicy) error {
	var windowStartedAt time.Time
	var sentCount int64
	err := tx.QueryRow(ctx, `SELECT window_started_at, sent_count FROM account_email_send_quota_bucket WHERE singleton FOR UPDATE`).Scan(&windowStartedAt, &sentCount)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = tx.Exec(ctx, `INSERT INTO account_email_send_quota_bucket (singleton, window_started_at, sent_count) VALUES (true, $1, 0)`, now)
		if err != nil {
			return ErrUnavailable
		}
		windowStartedAt, sentCount = now, 0
	} else if err != nil || windowStartedAt.IsZero() || sentCount < 0 {
		return ErrUnavailable
	}
	if !now.Before(windowStartedAt.Add(policy.SendAccountWindow)) {
		windowStartedAt, sentCount = now, 0
	}
	if uint64(sentCount) >= policy.SendAccountMaximum {
		return ErrExhausted
	}
	if _, err := tx.Exec(ctx, `UPDATE account_email_send_quota_bucket SET window_started_at = $1, sent_count = $2 WHERE singleton`, windowStartedAt, sentCount+1); err != nil {
		return ErrUnavailable
	}
	return nil
}

func admitAddressEmailSend(ctx context.Context, tx pgx.Tx, now time.Time, policy AccountPolicy, addressDigest []byte) error {
	var windowStartedAt time.Time
	var sentCount int64
	err := tx.QueryRow(ctx, `SELECT window_started_at, sent_count FROM address_email_send_quota_buckets WHERE address_digest = $1 FOR UPDATE`, addressDigest).Scan(&windowStartedAt, &sentCount)
	if errors.Is(err, pgx.ErrNoRows) {
		_, err = tx.Exec(ctx, `INSERT INTO address_email_send_quota_buckets (address_digest, window_started_at, sent_count) VALUES ($1, $2, 0)`, addressDigest, now)
		if err != nil {
			return ErrUnavailable
		}
		windowStartedAt, sentCount = now, 0
	} else if err != nil || windowStartedAt.IsZero() || sentCount < 0 {
		return ErrUnavailable
	}
	if !now.Before(windowStartedAt.Add(policy.SendAddressWindow)) {
		windowStartedAt, sentCount = now, 0
	}
	if uint64(sentCount) >= policy.SendAddressMaximum {
		return ErrExhausted
	}
	if _, err := tx.Exec(ctx, `UPDATE address_email_send_quota_buckets SET window_started_at = $1, sent_count = $2 WHERE address_digest = $3`, windowStartedAt, sentCount+1, addressDigest); err != nil {
		return ErrUnavailable
	}
	return nil
}
