package runtimesettings

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const gitCredentialKey = "fleet.git.credential" // #nosec G101 -- the row's name, not credential material.

// The row's scope is fixed in the authenticated data, so an envelope copied
// from another row does not open here.
var gitCredentialRecord = uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm/fleet-git-credential")).String()

const gitProposalKey = "fleet.git.proposal"

// Bind the envelope to the actual publication destination. A later settings
// change cannot reassign this credential, even between reading and writing.
func gitProposalRecord(repository string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("brewmdm/fleet-git-proposal/"+repository)).String()
}

// The record label lets Settings recognise a changed destination without
// opening the token. Only the authenticated record passed to Open authorises use.
type gitCredentialEnvelope struct {
	endpointsecret.SealedValue
	RepositoryBinding string `json:"repositoryBinding,omitempty"`
}

// GitCredential keeps separate read and proposal tokens. Each
// token is sealed by the instance key before it is stored.
type GitCredential struct {
	pool   *pgxpool.Pool
	cipher endpointsecret.Cipher
}

// NewGitCredential uses the same custody as the other saved connections.
func NewGitCredential(pool *pgxpool.Pool, cipher endpointsecret.Cipher) *GitCredential {
	return &GitCredential{pool: pool, cipher: cipher}
}

// GitCredentialView says whether a token is saved. No read returns the token.
type GitCredentialView struct {
	Revision         int64 `json:"revision"`
	Saved            bool  `json:"saved"`
	NeedsReplacement bool  `json:"needsReplacement,omitempty"`
}

type rowQueryer interface {
	QueryRow(ctx context.Context, sql string, arguments ...any) pgx.Row
}

func readSealed(ctx context.Context, q rowQueryer, key string) (int64, []byte, error) {
	var revision int64
	var sealed []byte
	err := q.QueryRow(ctx, `SELECT revision, NULLIF(value->0,'null'::jsonb) FROM runtime_settings WHERE key=$1`, key).Scan(&revision, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, nil
	}
	if err != nil {
		return 0, nil, ErrUnavailable
	}
	return revision, sealed, nil
}

// Read reports whether a token is saved.
func (c *GitCredential) Read(ctx context.Context, session auth.Session) (GitCredentialView, error) {
	return c.view(ctx, session, gitCredentialKey)
}

func (c *GitCredential) view(ctx context.Context, session auth.Session, key string) (GitCredentialView, error) {
	var view GitCredentialView
	err := store.WithTx(ctx, c.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, ReadCapability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		revision, sealed, err := readSealed(ctx, tx, key)
		view = GitCredentialView{Revision: revision, Saved: sealed != nil}
		if err != nil || key != gitProposalKey || !view.Saved {
			return err
		}
		var envelope gitCredentialEnvelope
		if json.Unmarshal(sealed, &envelope) != nil {
			return ErrUnavailable
		}
		connection, err := NewStore(c.pool, Shipped).GitConnectionTx(ctx, tx)
		if err != nil {
			return err
		}
		view.NeedsReplacement = envelope.RepositoryBinding != gitProposalRecord(connection.Repository)
		return nil
	})
	if err != nil {
		return GitCredentialView{}, err
	}
	return view, nil
}

// Save replaces the token, or removes it when token is nil.
func (c *GitCredential) Save(ctx context.Context, session auth.Session, expected int64, token *string) (GitCredentialView, error) {
	if expected < 0 || token != nil && !validGitToken(*token) {
		return GitCredentialView{}, ErrInvalidValue
	}
	return c.save(ctx, session, gitCredentialKey, gitCredentialRecord, expected, token)
}

func (c *GitCredential) save(ctx context.Context, session auth.Session, key, record string, expected int64, value *string) (GitCredentialView, error) {
	var sealed []byte
	if value != nil {
		envelope, err := c.cipher.Seal(ctx, record, []byte(*value))
		if err != nil {
			return GitCredentialView{}, ErrUnavailable
		}
		stored := gitCredentialEnvelope{SealedValue: envelope}
		if key == gitProposalKey {
			stored.RepositoryBinding = record
		}
		if sealed, err = json.Marshal(stored); err != nil {
			return GitCredentialView{}, ErrUnavailable
		}
	}
	revision, err := replaceSealed(ctx, c.pool, session, key, expected, sealed)
	if err != nil {
		return GitCredentialView{}, err
	}
	return GitCredentialView{Revision: revision, Saved: value != nil}, nil
}

// Token opens the saved token for one read of the repository. It is empty when
// none is saved. An envelope that does not open is an error, so a private
// repository is never read as if no token had been saved.
func (c *GitCredential) Token(ctx context.Context) (string, error) {
	return c.open(ctx, gitCredentialKey, gitCredentialRecord)
}

func (c *GitCredential) open(ctx context.Context, key, record string) (string, error) {
	_, sealed, err := readSealed(ctx, c.pool, key)
	if err != nil || sealed == nil {
		return "", err
	}
	var envelope endpointsecret.SealedValue
	if json.Unmarshal(sealed, &envelope) != nil {
		return "", ErrUnavailable
	}
	plain, err := c.cipher.Open(ctx, record, envelope)
	if err != nil {
		return "", ErrUnavailable
	}
	defer clear(plain)
	return string(plain), nil
}

// validGitToken admits what an Authorization header can carry unchanged.
func validGitToken(token string) bool {
	limits, err := adminapi.FleetConfigLimitsV1()
	return err == nil && token != "" && uint64(len(token)) <= limits.GeneralStringUTF8Bytes &&
		!strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r > '~' })
}

// ReadProposal reports whether the saved token matches the current repository.
func (c *GitCredential) ReadProposal(ctx context.Context, session auth.Session) (GitCredentialView, error) {
	return c.view(ctx, session, gitProposalKey)
}

// SaveProposal replaces the optional write token or removes it with nil.
func (c *GitCredential) SaveProposal(ctx context.Context, session auth.Session, expected int64, token *string) (GitCredentialView, error) {
	if expected < 0 || token != nil && !validGitToken(*token) {
		return GitCredentialView{}, ErrInvalidValue
	}
	if token == nil {
		return c.save(ctx, session, gitProposalKey, "", expected, nil)
	}
	repository, err := FleetGitRepository.Get(ctx, NewStore(c.pool, Shipped))
	if err != nil {
		return GitCredentialView{}, err
	}
	if repository == "" {
		return GitCredentialView{}, ErrInvalidValue
	}
	return c.save(ctx, session, gitProposalKey, gitProposalRecord(repository), expected, token)
}

// ProposalToken opens the token for publishing a proposal to the saved repository.
func (c *GitCredential) ProposalToken(ctx context.Context, repository string) (string, error) {
	return c.open(ctx, gitProposalKey, gitProposalRecord(repository))
}

// GitProposalRevisionTx lets the authorised proposal writer check for a
// token change alongside the saved connection without opening either token.
func GitProposalRevisionTx(ctx context.Context, tx pgx.Tx) (int64, error) {
	revision, sealed, err := readSealed(ctx, tx, gitProposalKey)
	if sealed == nil {
		return 0, err
	}
	return revision, err
}
