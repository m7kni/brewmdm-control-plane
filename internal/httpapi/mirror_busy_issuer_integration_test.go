package httpapi

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrormaterialization"
)

func TestMirrorMaterializationWaitsForBusyIssuingAgent(t *testing.T) {
	t.Parallel()
	proof := newMirrorMaterializationProof(t)
	ctx, pool := t.Context(), proof.harness.ApplicationPool()
	tokens, err := apitoken.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	owner := auth.Session{ID: proof.ownerSessionID, UserID: proof.ownerUserID, Scope: auth.GeneralSession}
	agent, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "mirror issuer", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	use, err := tokens.AdmitAgent(ctx, agent.Secret, "POST /api/v1/homebrew-mirror-materialiser-credentials")
	if err != nil {
		t.Fatal(err)
	}
	actor := auth.Session{UserID: use.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(use.TokenID), UseID: use.UseID, Capability: authz.PolicyActivate}}
	service := mirrormaterialization.NewService(mirrormaterialization.NewPostgresRepository(pool, nil))
	credential, err := service.IssueMaterialiserCredential(auth.WithAdmittedAgent(ctx, actor), actor)
	if err != nil {
		t.Fatal(err)
	}
	proof.materialiserToken = credential.Token

	// Ordinary agent admission holds this row FOR UPDATE. Release it as
	// soon as PostgreSQL observes the mirror request waiting on that row.
	busy := func(t *testing.T) {
		t.Helper()
		wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		locker, pid := beginMirrorLocker(wait, t, proof.harness.AdminPool(), "SELECT pg_backend_pid() FROM api_tokens WHERE id=$1 FOR UPDATE", use.TokenID)
		done := make(chan error, 1)
		go func() {
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				var blocked bool
				err := proof.harness.AdminPool().QueryRow(wait, "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", pid).Scan(&blocked)
				if err != nil {
					done <- err
					return
				}
				if blocked {
					done <- locker.Commit(wait)
					return
				}
				select {
				case <-ticker.C:
				case <-wait.Done():
					done <- wait.Err()
					return
				}
			}
		}()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("did not observe and release the agent lock: %v", err)
			}
		})
	}
	t.Run("pins", func(t *testing.T) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, proof.server.URL+mirrormaterialization.MirrorPinsPath, strings.NewReader(`{"mirrorBaseUrl":"https://mirror.example.test/"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(proof.materialiserToken))
		busy(t)
		response, err := proof.server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if body := readProofBody(t, response); response.StatusCode != http.StatusOK {
			t.Errorf("pins = %d %s, want 200", response.StatusCode, body)
		}
	})
	t.Run("claim", func(t *testing.T) {
		busy(t)
		proof.createAndClaim(t)
	})
	t.Run("receipt", func(t *testing.T) {
		busy(t)
		response := proof.record(t, false)
		if body := readProofBody(t, response); response.StatusCode != http.StatusCreated {
			t.Errorf("receipt = %d %s, want 201", response.StatusCode, body)
		}
	})
}
