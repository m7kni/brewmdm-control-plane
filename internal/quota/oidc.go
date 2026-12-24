package quota

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-protocol/go/wave4auth"
)

// OIDCAuthorizationStartPolicy is the published global budget of the OIDC
// authorization-start boundary.
func OIDCAuthorizationStartPolicy() BucketPolicy {
	return BucketPolicy{
		Burst:       wave4auth.OIDCV1AuthorizationStartGlobalBurst,
		RefillEvery: time.Duration(wave4auth.OIDCV1AuthorizationStartGlobalRefillMilliseconds) * time.Millisecond,
	}
}

// OIDCAdmissionController admits OIDC authorization starts and nothing else.
type OIDCAdmissionController struct {
	policy BucketPolicy
}

// NewOIDCAdmissionController cannot accept runtime or caller-selected bounds.
func NewOIDCAdmissionController() (*OIDCAdmissionController, error) {
	policy := OIDCAuthorizationStartPolicy()
	if !validBucketPolicy(policy) {
		return nil, ErrInvalidPolicy
	}
	return &OIDCAdmissionController{policy: policy}, nil
}

// AdmitOIDCAuthorizationStart consumes the global budget inside the caller's
// transaction, before connection locking or attempt persistence.
func (controller *OIDCAdmissionController) AdmitOIDCAuthorizationStart(ctx context.Context, tx pgx.Tx) error {
	if controller == nil || tx == nil || !validBucketPolicy(controller.policy) {
		return ErrUnavailable
	}
	result, err := admitGlobalBucket(ctx, tx, BucketOIDCAuthorizationStartGlobal, controller.policy)
	return admissionError(result, err)
}

func admissionError(result Result, err error) error {
	if err != nil {
		return err
	}
	switch result.Decision {
	case DecisionAdmitted:
		return nil
	case DecisionRetry:
		return ErrExhausted
	default:
		return ErrUnavailable
	}
}
