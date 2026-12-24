package fleetconfig

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
)

// Results of a verified delivery.
const (
	GitWebhookReady   = "ready"
	GitWebhookQueued  = "queued"
	GitWebhookIgnored = "ignored"
)

var (
	// ErrGitWebhookSignature covers a missing secret too, so an unsigned caller
	// cannot learn whether a webhook is set up.
	ErrGitWebhookSignature = errors.New("webhook signature refused")
	ErrGitWebhookPayload   = errors.New("webhook payload refused")
)

// ReceiveGitWebhook verifies one GitHub delivery and, for a push to the saved
// repository and ref, asks for a comparison. The delivery supplies no
// configuration: the comparison reads the repository itself and applies nothing.
// The bounded body is read before the secret is looked up, so that its size gets
// the same answer with and without a saved secret.
func (service *Service) ReceiveGitWebhook(ctx context.Context, event, signature string, body io.Reader) (string, error) {
	encoded, prefixed := strings.CutPrefix(signature, "sha256=")
	claimed, err := hex.DecodeString(encoded)
	if !prefixed || err != nil || len(claimed) != sha256.Size || service.gitCredential == nil {
		return "", ErrGitWebhookSignature
	}
	raw, err := io.ReadAll(body)
	if err != nil {
		return "", err
	}
	secret, err := service.gitCredential.WebhookSecret(ctx)
	if err != nil {
		return "", failure("unavailable")
	}
	if secret == "" {
		return "", ErrGitWebhookSignature
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(raw)
	if !hmac.Equal(mac.Sum(nil), claimed) {
		return "", ErrGitWebhookSignature
	}
	switch event {
	case "ping":
		return GitWebhookReady, nil
	case "push":
	default:
		return GitWebhookIgnored, nil
	}
	var push struct {
		Ref        string `json:"ref"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	}
	if json.Unmarshal(raw, &push) != nil || push.Ref == "" {
		return "", ErrGitWebhookPayload
	}
	connection, err := service.settings.GitConnection(ctx)
	if err != nil {
		return "", failure("unavailable")
	}
	if !pushConcerns(connection, push.Repository.FullName, push.Ref) {
		return GitWebhookIgnored, nil
	}
	if service.gitCredential.RequestGitComparison(ctx) != nil {
		return "", failure("unavailable")
	}
	return GitWebhookQueued, nil
}

func pushConcerns(connection runtimesettings.GitConnection, repository, ref string) bool {
	return connection.Repository != "" && connection.Environment != "" && strings.EqualFold(connection.Repository, repository) &&
		(ref == connection.Ref || ref == "refs/heads/"+connection.Ref || ref == "refs/tags/"+connection.Ref)
}
