package accessread

import (
	"context"

	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/emailaddress"
)

func (service *Service) pendingEmail(ctx context.Context, tx pgx.Tx, userID string) *string {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return nil
	}
	defer func() { _ = sp.Rollback(ctx) }()
	var sealed brewcrypto.SealedEmailIdentity
	if err := sp.QueryRow(ctx, `SELECT nonce,ciphertext,tag FROM oidc_email_preassignments WHERE user_id=$1`, userID).Scan(&sealed.Nonce, &sealed.Ciphertext, &sealed.Tag); err != nil {
		return nil
	}
	plain, err := service.ssoProfiles.OpenAssignmentEmailInTx(ctx, sp, userID, sealed)
	if err != nil {
		return nil
	}
	defer clear(plain)
	canonical, err := emailaddress.Canonical(string(plain))
	if err != nil || sp.Commit(ctx) != nil {
		return nil
	}
	return &canonical
}
