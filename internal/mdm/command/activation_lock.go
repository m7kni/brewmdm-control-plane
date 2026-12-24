package command

import (
	"context"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
)

const activationLockBypassCodeKey = "ActivationLockBypassCode"

// WithActivationLockCustody enables bypass-code escrow for authenticated
// ActivationLockBypassCode results. Without it the code is still redacted from
// every durable result copy and is simply not escrowed.
func (queue *PostgresQueue) WithActivationLockCustody(custody mdmboundary.EscrowCustody) *PostgresQueue {
	queue.activationLockCustody = custody
	return queue
}

// extractActivationLockBypassCode returns a copy of the top-level response
// code, only from a well-formed plist whose secret keys are spelled literally.
// The caller clears it.
func extractActivationLockBypassCode(raw []byte) []byte {
	if len(raw) == 0 || len(raw) > maximumResultsBytes {
		return nil
	}
	parsed, encodedSecretKey, err := parseResultPlist(raw)
	if err != nil || encodedSecretKey {
		return nil
	}
	code, ok := parsed[activationLockBypassCodeKey].(string)
	if !ok || !activationlock.ValidCode([]byte(code)) {
		return nil
	}
	return []byte(code)
}

// prepareActivationLockEscrow seals a returned code before the result
// transaction opens, so sealing never holds the transaction while it reads the
// instance DEK. The ciphertext is discarded unless the locked queue row proves
// an in-flight ActivationLockBypassCode command.
func (queue *PostgresQueue) prepareActivationLockEscrow(ctx context.Context, raw []byte) *activationlock.Prepared {
	if queue.activationLockCustody == nil {
		return nil
	}
	code := extractActivationLockBypassCode(raw)
	if code == nil {
		return nil
	}
	defer clear(code)
	prepared, err := activationlock.Prepare(ctx, queue.activationLockCustody, code)
	if err != nil {
		// Unsealable now: the custody stays pending and the sweep asks again.
		return nil
	}
	return prepared
}
