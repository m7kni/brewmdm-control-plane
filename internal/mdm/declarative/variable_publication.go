package declarative

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The subject alone survives a retry. Nil endpoint, once bound, means the
// original enrolment's agentless subject. No retry can adopt another subject.
type declarationVariableSubject struct {
	bound    bool
	endpoint uuid.UUID
}

type declarationVariableFence struct {
	publication *customattribute.PublicationRead
	subject     *declarationVariableSubject
	admitted    uuid.UUID
	live        uuid.UUID
	custom      bool
	ids         []uuid.UUID
	values      map[uuid.UUID]string
}

func (f *declarationVariableFence) lookup(ctx context.Context, tx pgx.Tx, target *configvariable.Target, name, rawID string) (string, error) {
	if f.admitted == uuid.Nil || f.admitted != f.live {
		return "", ErrDeclarationNotFound
	}
	id, err := canonicalid.Read(rawID)
	if err != nil {
		return "", configvariable.ErrUnresolved
	}
	if err := f.publication.Observe(ctx, tx); err != nil {
		return "", err
	}
	endpoint, err := target.ResolveEndpoint(ctx, tx)
	if err != nil {
		return "", err
	}
	if f.subject.bound && endpoint != f.subject.endpoint {
		return "", ErrDeclarationNotFound
	}
	value, err := target.Lookup(ctx, tx, name)
	if err != nil {
		return "", err
	}
	*f.subject = declarationVariableSubject{bound: true, endpoint: endpoint}
	if _, seen := f.values[id]; !seen {
		f.ids = append(f.ids, id)
		f.values[id] = value
	}
	return value, nil
}

func (f *declarationVariableFence) checkInputs(ctx context.Context, tx pgx.Tx, request Request) error {
	if len(f.ids) == 0 {
		return nil
	}
	return f.publication.CheckDeclarationInputs(ctx, tx, request.EnrolmentID, f.subject.endpoint, f.ids, func() (bool, error) {
		target, err := readDeclarationVariableTarget(ctx, tx, request, nil)
		if err != nil {
			return false, err
		}
		endpoint, err := target.ResolveEndpoint(ctx, tx)
		if err != nil {
			return false, err
		}
		if endpoint != f.subject.endpoint {
			return false, ErrDeclarationNotFound
		}
		for _, id := range f.ids {
			value, err := target.Lookup(ctx, tx, "custom_attribute:"+id.String())
			if errors.Is(err, configvariable.ErrUnresolved) {
				// Omission, retirement and script replacement never release the
				// previously rendered value, including a display-only result.
				return false, errFencedVariableUnresolved
			}
			if err != nil {
				return false, err
			}
			if value != f.values[id] {
				return false, nil
			}
		}
		return true, nil
	})
}

type fencedDeclarationRead func(context.Context, pgx.Tx, *mdmdb.Queries, *declarationVariableFence) (Response, error)

func (engine *PostgresEngine) withDeclarationVariableFence(ctx context.Context, request Request, protected bool, read fencedDeclarationRead) (Response, error) {
	// In-process engine callers without signed admission still have to match
	// the enrolment and generation from their request. A signed transport can
	// never use that path, even if its certificate proof is missing or invalid.
	unsigned := !protected && !request.RequireIssuedIdentity && request.DeferDispatch == nil && len(request.SignerCertificateDER) == 0
	signer, err := declarationReadSigner(request, protected || request.RequireIssuedIdentity, unsigned)
	if err != nil {
		return Response{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, protectedReadBudget)
	defer cancel()
	var subject declarationVariableSubject
	var response Response
	err = customattribute.DecideWithPublication(ctx, "declarative-delivery", func(publication *customattribute.PublicationRead) error {
		fence := declarationVariableFence{publication: publication, subject: &subject, admitted: request.AuthenticationGeneration, values: make(map[uuid.UUID]string)}
		var err error
		response, err = engine.lockedDeclarationAttempt(ctx, request, signer, protected, nil, func(ctx context.Context, tx pgx.Tx, queries *mdmdb.Queries, generation uuid.UUID) (Response, error) {
			if !protected && (fence.admitted == uuid.Nil || fence.admitted != generation) {
				return Response{}, ErrDeclarationNotFound
			}
			fence.live = generation
			staged, err := read(ctx, tx, queries, &fence)
			if err != nil {
				return staged, err
			}
			if (!protected || subject.bound) && !fence.custom {
				// The fresh selection may not downgrade a custom delivery to
				// a different route, including on a retry after a protected read.
				return staged, ErrDeclarationNotFound
			}
			return staged, fence.checkInputs(ctx, tx, request)
		}, publication.Confirm)
		return err
	})
	if err != nil {
		return Response{}, err
	}
	return response, nil
}
