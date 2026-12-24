package runtimesettings

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// FileVaultRotationAfterReveal is the Owner's rotate-after-reveal policy.
type FileVaultRotationAfterReveal struct {
	Enabled bool
	Delay   time.Duration
}

// ReadFileVaultRotationAfterReveal reads both values from the same snapshot.
// An unreadable explicit setting is an error, not a reason to rotate.
func ReadFileVaultRotationAfterReveal(ctx context.Context, settings *Store, tx pgx.Tx) (FileVaultRotationAfterReveal, error) {
	keys := []string{FileVaultRotateAfterReveal.Key(), FileVaultRotateAfterRevealDelaySeconds.Key()}
	var source Source
	var err error
	if tx == nil {
		source, err = settings.read(ctx, keys...)
	} else {
		source, err = settings.ReadInTx(ctx, tx, keys...)
	}
	if err != nil {
		return FileVaultRotationAfterReveal{}, err
	}
	enabled, err := FileVaultRotateAfterReveal.Get(ctx, source)
	if err != nil {
		return FileVaultRotationAfterReveal{}, err
	}
	seconds, err := FileVaultRotateAfterRevealDelaySeconds.Get(ctx, source)
	if err != nil {
		return FileVaultRotationAfterReveal{}, err
	}
	return FileVaultRotationAfterReveal{Enabled: enabled, Delay: time.Duration(seconds) * time.Second}, nil
}
