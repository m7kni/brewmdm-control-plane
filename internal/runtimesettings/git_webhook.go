package runtimesettings

import (
	"context"
	"crypto/rand"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

const gitWebhookKey = "fleet.git.webhook"

var gitWebhookRecord = uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm/fleet-git-webhook")).String()

// GitWebhookView says whether a webhook secret is saved. Secret is present only
// in the answer to the request that created it.
type GitWebhookView struct {
	GitCredentialView
	Secret string `json:"secret,omitempty"`
}

// ReadWebhook reports whether a webhook secret is saved.
func (c *GitCredential) ReadWebhook(ctx context.Context, session auth.Session) (GitWebhookView, error) {
	view, err := c.view(ctx, session, gitWebhookKey)
	return GitWebhookView{GitCredentialView: view}, err
}

// SaveWebhook creates a new secret, replacing any earlier one, or removes it.
func (c *GitCredential) SaveWebhook(ctx context.Context, session auth.Session, expected int64, enabled bool) (GitWebhookView, error) {
	if expected < 0 {
		return GitWebhookView{}, ErrInvalidValue
	}
	var secret *string
	if enabled {
		created := rand.Text()
		secret = &created
	}
	view, err := c.save(ctx, session, gitWebhookKey, gitWebhookRecord, expected, secret)
	if err != nil {
		return GitWebhookView{}, err
	}
	out := GitWebhookView{GitCredentialView: view}
	if secret != nil {
		out.Secret = *secret
	}
	return out, nil
}

// WebhookSecret opens the secret for one delivery. It is empty when none is saved.
func (c *GitCredential) WebhookSecret(ctx context.Context) (string, error) {
	return c.open(ctx, gitWebhookKey, gitWebhookRecord)
}

// RequestGitComparison marks that a verified push arrived. Any node may receive
// it, and the node that runs scheduled work takes it, so the mark is stored in
// the second element of the webhook's row. It is not a settings change. Each push
// writes its own mark.
func (c *GitCredential) RequestGitComparison(ctx context.Context) error {
	if _, err := c.pool.Exec(ctx, `UPDATE runtime_settings SET value=jsonb_set(value,'{1}',to_jsonb(gen_random_uuid())) WHERE key='fleet.git.webhook' AND value->0<>'null'::jsonb`); err != nil {
		return ErrUnavailable
	}
	return nil
}

// PendingGitComparison returns the mark of the last push that waits for a
// comparison. It is empty when none waits.
func (c *GitCredential) PendingGitComparison(ctx context.Context) (string, error) {
	var mark string
	err := c.pool.QueryRow(ctx, `SELECT coalesce(value->>1,'') FROM runtime_settings WHERE key=$1`, gitWebhookKey).Scan(&mark)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUnavailable
	}
	return mark, nil
}

// FinishGitComparison clears the mark that a finished comparison read before it
// began. A push that arrived since then keeps its own mark.
func (c *GitCredential) FinishGitComparison(ctx context.Context, mark string) error {
	if mark == "" {
		return nil
	}
	if _, err := c.pool.Exec(ctx, `UPDATE runtime_settings SET value=jsonb_set(value,'{1}','null'::jsonb) WHERE key='fleet.git.webhook' AND value->>1=$1`, mark); err != nil {
		return ErrUnavailable
	}
	return nil
}
