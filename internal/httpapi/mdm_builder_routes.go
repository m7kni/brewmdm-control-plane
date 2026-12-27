package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/builderread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// MDMBuilderRoutesConfig mounts the frozen configuration-builder schema reads
// (BMC-0181.01; docs/design/mdm-configuration-builder.md). They serve the
// generated catalogue only: no configured intent, payload or device fact.
type MDMBuilderRoutesConfig struct {
	Pool           *pgxpool.Pool
	ExpectedOrigin string
	// ResponseBytes bounds the administrative diff-with-values body. Zero reads
	// responseBytes from api/admin-api-limits.v1.json.
	ResponseBytes uint64
}

// The route paths are part of the frozen builder contract.
const (
	mdmBuilderTypesPath      = "/api/v1/mdm/builder/types"
	mdmBuilderDescriptorPath = "/api/v1/mdm/builder/types/{family}/{schema}"
	mdmBuilderResponseBytes  = 4 << 20
)

// Apple schema file stems: letters, digits and . _ - ( ), as in
// com.apple.MCX(EnergySaver). Anything else is refused before lookup.
var mdmBuilderSchemaName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._()-]{0,127}$`)

var errMDMBuilderReadForbidden = errors.New("MDM builder read is forbidden")

type mdmBuilderRoutes struct {
	config  MDMBuilderRoutesConfig
	browser ownerEnrollmentRoutes
}

func MountMDMBuilderRoutes(router chi.Router, config MDMBuilderRoutesConfig) error {
	if router == nil || config.Pool == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("MDM builder reads require an installation pool and canonical HTTPS origin")
	}
	routes := mdmBuilderRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: auth.NewStore(config.Pool), expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, mdmBuilderTypesPath, agentOperation{authz.FleetRead, routes.types})
	router.Method(http.MethodGet, mdmBuilderDescriptorPath, agentOperation{authz.FleetRead, routes.descriptor})
	router.Method(http.MethodGet, mdmBuilderProfileDuplicatePath, agentOperation{authz.OperationsCreate, routes.profileDuplicate})
	routes.mountLibraryReads(router)
	routes.mountOwnerValueReads(router)
	return nil
}

func (routes mdmBuilderRoutes) validRead(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin) && r.URL.RawQuery == "" && !r.URL.ForceQuery && r.ContentLength == 0 && len(r.TransferEncoding) == 0 && emptyBody(r) && !headerPresent(r, "Content-Type") && !headerPresent(r, "Content-Encoding") && !headerPresent(r, "Idempotency-Key") && ownerTransportHeader(r, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(r, "Sec-Fetch-Mode", "cors")
}

// authorize re-resolves the persisted fleet.read capability (owner, admin,
// operator, auditor) in a read-only transaction, as the declarations read does.
// Saving stays on the declaration and profile routes with their own authority.
func (routes mdmBuilderRoutes) authorize(w http.ResponseWriter, r *http.Request) bool {
	if !routes.validRead(r) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return false
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return false
	}
	if err := routes.requireFleetRead(r.Context(), session); err != nil {
		if errors.Is(err, errMDMBuilderReadForbidden) {
			writeFailure(w, FailureSet{Authorization: err})
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return false
	}
	return true
}

func (routes mdmBuilderRoutes) requireFleetRead(ctx context.Context, session auth.Session) error {
	return routes.withFleetRead(ctx, session, nil)
}

// withFleetRead re-resolves persisted fleet.read through QualifyForList and,
// when read is non-nil, runs it in the SAME read-only transaction, so
// authority and data are one snapshot. Static catalogue reads succeed with a
// qualifying fleet.read assignment even when zero devices are visible.
func (routes mdmBuilderRoutes) withFleetRead(ctx context.Context, session auth.Session, read func(context.Context, pgx.Tx, time.Time) error) error {
	return routes.withScopedFleetRead(ctx, session, func(ctx context.Context, tx pgx.Tx, now time.Time, _ builderread.Scope) error {
		if read == nil {
			return nil
		}
		return read(ctx, tx, now)
	})
}

func (routes mdmBuilderRoutes) withScopedFleetRead(ctx context.Context, session auth.Session, read func(context.Context, pgx.Tx, time.Time, builderread.Scope) error) error {
	return routes.withBuilderReadSnapshot(ctx, func(ctx context.Context, tx pgx.Tx, now time.Time) error {
		actor, err := auth.ResolveActorForSession(ctx, tx, session, now, authz.FleetRead, auth.LockNone)
		if err != nil {
			return errMDMBuilderReadForbidden
		}
		qualified, err := auth.QualifyForList(ctx, tx, actor, auth.OperationFor("mdm.builder.read", authz.FleetRead))
		if err != nil {
			return errMDMBuilderReadForbidden
		}
		restricted, err := auth.AccessRestricted(ctx, tx, actor, qualified)
		if err != nil {
			return err
		}
		if read == nil {
			return nil
		}
		return read(ctx, tx, now, builderread.Scope{
			Restricted: restricted,
			UserID:     actor.Principal.UserID,
			Qualified:  qualified,
		})
	})
}

func (routes mdmBuilderRoutes) withBuilderReadSnapshot(ctx context.Context, read func(context.Context, pgx.Tx, time.Time) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return store.WithTx(ctx, routes.config.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return read(ctx, tx, now)
	})
}

func (routes mdmBuilderRoutes) types(w http.ResponseWriter, r *http.Request) {
	if !routes.authorize(w, r) {
		return
	}
	catalogue, err := schema.LoadBuilderCatalogue()
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	writeMDMBuilderJSON(w, catalogue)
}

func (routes mdmBuilderRoutes) descriptor(w http.ResponseWriter, r *http.Request) {
	family, schemaName := chi.URLParam(r, "family"), chi.URLParam(r, "schema")
	if (family != schema.BuilderFamilyDeclaration && family != schema.BuilderFamilyProfile) || !mdmBuilderSchemaName.MatchString(schemaName) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	if !routes.authorize(w, r) {
		return
	}
	descriptor, found, err := schema.LookupBuilderDescriptor(family, schemaName)
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	if !found {
		writeFailure(w, FailureSet{Resource: errors.New("MDM builder type not found")})
		return
	}
	writeMDMBuilderJSON(w, descriptor)
}

func writeMDMBuilderJSON(w http.ResponseWriter, value any) {
	body, err := json.Marshal(value)
	if err != nil || len(body) > mdmBuilderResponseBytes {
		writeFailure(w, FailureSet{Dependency: errors.New("MDM builder read exceeds response bound")})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, json.RawMessage(body))
}
