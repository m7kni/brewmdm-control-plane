package localadmin

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/escrowcustody"
)

// SetDisplayCustody supplies the instance cipher for optional OIDC display claims.
func (s *Service) SetDisplayCustody(factory *brewcrypto.TxCipherFactory) { s.displays = factory }

type primaryAccount struct {
	server, profile, full, short string
	attempt                      uuid.UUID
	lock                         bool
}

var primaryShortName = regexp.MustCompile("^[a-z][a-z0-9._-]{0,30}$")

func (p *primaryAccount) normalise() {
	p.full = strings.TrimSpace(p.full)
	if utf8.RuneCountInString(p.full) > 128 || strings.IndexFunc(p.full, unicode.IsControl) >= 0 {
		p.full = ""
	}
	local, _, _ := strings.Cut(p.short, "@")
	p.short = strings.ToLower(local)
	if !primaryShortName.MatchString(p.short) {
		p.short = ""
	}
	if p.short == "" || p.full == "" {
		p.lock = false
	}
}

func (s *Service) primaryAccount(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (*primaryAccount, error) {
	var p primaryAccount
	var binding brewcrypto.OIDCDisplayContext
	err := tx.QueryRow(ctx, `SELECT a.server_id,a.profile_uuid,a.id,l.lock_primary_account,COALESCE(u.display_name,''),COALESCE(d.user_name,''),i.user_id::text,i.id::text,i.connection_id::text,i.issuer,i.subject
 FROM mdm_ade_enrolment_bridges b JOIN mdm_ade_sign_in_attempts a ON a.challenge_sha256=b.challenge_sha256 AND a.state='issued'
 JOIN mdm_ade_sign_in_policies l ON l.server_id=a.server_id AND l.profile_uuid=a.profile_uuid AND l.prefill_primary_account
 JOIN mdm_ade_profiles p ON p.server_id=l.server_id AND p.profile_uuid=l.profile_uuid AND p.platform='macos'
 JOIN users u ON u.id=a.user_id JOIN oidc_identities i ON i.id=a.oidc_identity_id AND i.user_id=u.id
 LEFT JOIN scim_identities d ON d.oidc_identity_id=i.id AND d.active
 WHERE b.actual_enrolment_id=$1 AND b.state='active' FOR SHARE OF l`, enrolment).Scan(&p.server, &p.profile, &p.attempt, &p.lock, &p.full, &p.short, &binding.UserID, &binding.IdentityID, &binding.ConnectionID, &binding.Issuer, &binding.Subject)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if s.displays != nil && (p.short == "" || p.full == "") {
		s.fillDisplay(ctx, tx, binding, &p)
	}
	p.normalise()
	if p.short == "" && p.full == "" {
		return nil, nil
	}
	return &p, nil
}

func (s *Service) fillDisplay(ctx context.Context, tx pgx.Tx, binding brewcrypto.OIDCDisplayContext, p *primaryAccount) {
	sp, err := tx.Begin(ctx)
	if err != nil {
		return
	}
	defer func() { _ = sp.Rollback(ctx) }()
	var sealed brewcrypto.SealedOIDCDisplay
	if sp.QueryRow(ctx, `SELECT nonce,ciphertext,tag FROM oidc_display_snapshots WHERE oidc_identity_id=$1 AND user_id=$2`, binding.IdentityID, binding.UserID).Scan(&sealed.Nonce, &sealed.Ciphertext, &sealed.Tag) != nil {
		return
	}
	plain, err := s.displays.OpenOIDCDisplayInTx(ctx, sp, binding, sealed)
	if err != nil {
		return
	}
	defer clear(plain)
	var claims struct {
		Name     string `json:"name"`
		Email    string `json:"email"`
		Verified bool   `json:"emailVerified"`
	}
	if json.Unmarshal(plain, &claims) != nil || sp.Commit(ctx) != nil {
		return
	}
	if p.full == "" {
		p.full = claims.Name
	}
	if p.short == "" && claims.Verified {
		p.short = claims.Email
	}
}

// applyPrimaryAccount adds names to the same command as any managed administrator.
// A command with administrator custody must still pass the password checks.
func applyPrimaryAccount(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery, command map[string]any) (bool, error) {
	var v openVersion
	var full, short *string
	var lock, only bool
	err := tx.QueryRow(ctx, `SELECT enrolment_id,device_channel_id,authentication_generation,primary_account_full_name,primary_account_user_name,lock_primary_account,
 NOT EXISTS(SELECT 1 FROM mdm_ade_local_admin_custody WHERE command_id=$1)
 FROM mdm_ade_primary_account_prefills WHERE command_id=$1 AND state='pending' FOR SHARE`, d.CommandID).Scan(&v.enrolment, &v.channel, &v.generation, &full, &short, &lock, &only)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil || v.enrolment != d.EnrolmentID {
		return false, mdmcommand.ErrSecretUnavailable
	}
	if err = escrowcustody.RequireCurrentGeneration(ctx, tx, v.enrolment, v.channel, v.generation); err != nil {
		return false, err
	}
	command["DontAutoPopulatePrimaryAccountInfo"] = false
	command["SkipPrimarySetupAccountCreation"] = false
	if full != nil {
		command["PrimaryAccountFullName"] = *full
	}
	if short != nil {
		command["PrimaryAccountUserName"] = *short
	}
	if lock {
		command["LockPrimaryAccountInfo"] = true
	}
	return only, nil
}
