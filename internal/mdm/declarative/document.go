package declarative

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetstorage"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ProductivityDocument is deliberately separate from the fleet-readable
// collection. It contains a current operator declaration. For a private
// asset, it holds only the metadata needed to replace the file, not its
// locator, integrity data or bytes. This reader never resolves an asset or URL.
type ProductivityDocument struct {
	DeclarationID string          `json:"declarationId"`
	RevisionID    string          `json:"revisionId"`
	Identifier    string          `json:"identifier"`
	Type          string          `json:"type"`
	Payload       json.RawMessage `json:"payload"`
}

// ProductivityDocumentReader exposes no mutation or asset-resolution methods.
// Its pool must be the same installation pool as the authenticated browser route.
// No appender is needed: opening a document has no audit or outbox effect.
type ProductivityDocumentReader interface {
	ReadProductivityDocument(context.Context, auth.Session, string) (ProductivityDocument, error)
}

func NewProductivityDocumentReader(pool *pgxpool.Pool) ProductivityDocumentReader {
	return &OperatorService{pool: pool}
}

type DocumentBlockReason string

const (
	DocumentGroupManaged    DocumentBlockReason = "group-managed"
	DocumentUnsupported     DocumentBlockReason = "unsupported-editor"
	DocumentProtectedValues DocumentBlockReason = "protected-values"
)

func (reason DocumentBlockReason) Error() string { return string(reason) }
func (DocumentBlockReason) Unwrap() error        { return ErrOperatorConflict }

func admittedProductivityType(kind string) bool {
	switch kind {
	case "com.apple.configuration.intelligence.settings", "com.apple.configuration.external-intelligence.settings",
		"com.apple.configuration.siri.settings", "com.apple.configuration.keyboard.settings",
		"com.apple.configuration.safari.settings", "com.apple.configuration.safari.bookmarks", "com.apple.configuration.safari.extensions.settings",
		"com.apple.configuration.screensharing.connection", "com.apple.configuration.screensharing.connection.group", "com.apple.configuration.screensharing.host.settings",
		"com.apple.configuration.content-cache.settings", "com.apple.configuration.migration-assistant.settings", "com.apple.configuration.math.settings", "com.apple.configuration.accessibility.settings":
		return true
	}
	return false
}

// openDocumentTypes maps the other declaration types an Owner may reopen to
// their class. They can contain administrator-defined keys or secret members
// such as organisation information's Proof.IdentityToken. Only ordinary,
// unmasked payloads belong to the editor.
var openDocumentTypes = map[string]string{
	"com.apple.configuration.package":        "configuration",
	betaProgrammeDeclarationType:             "configuration",
	"com.apple.management.properties":        managementClass,
	"com.apple.management.organization-info": managementClass,
}

// documentAdmission reports whether an operator's declaration may be reopened and
// whether its payload must first be shown to hold no masked member.
func documentAdmission(class, kind string) (admitted, open bool) {
	if class == "asset" {
		return kind == dataAssetType || assetstorage.IsCredential(kind), false
	}
	if openClass, found := openDocumentTypes[kind]; found {
		return class == openClass, true
	}
	return class == "configuration" && admittedProductivityType(kind), false
}

// holdsMaskedMember reports whether a read would mask any member of a payload, by
// the one masking list (internal/auditexport). It reads key names, JSON kinds and
// payload types, never what a value contains.
func holdsMaskedMember(value any) bool {
	switch typed := value.(type) {
	case map[string]any:
		payloadType := auditexport.PayloadTypeOf(typed)
		for key, child := range typed {
			if auditexport.SensitiveMember(key, auditexport.ValueKind(child)) ||
				payloadType != "" && (auditexport.SensitivePath(payloadType, key) || auditexport.SensitiveInline(payloadType, key)) ||
				holdsMaskedMember(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if holdsMaskedMember(child) {
				return true
			}
		}
	}
	return false
}

// ReadProductivityDocument re-resolves fresh native Owner authority in the SAME
// transaction as the selected revision. The authority predicate locks session,
// user and credential rows, so PostgreSQL READ ONLY would refuse its locks.
// No document, receipt or audit row is mutated. OperationsCreate and FleetRead are
// not sufficient. IDs, timestamps and browser role hints never grant access.
func (service *OperatorService) ReadProductivityDocument(ctx context.Context, session auth.Session, id string) (ProductivityDocument, error) {
	var document ProductivityDocument
	if service == nil || service.pool == nil {
		return document, ErrOperatorUnavailable
	}
	actor, sessionID, err := auth.OperationIdentity(session)
	if err != nil {
		return document, ErrOperatorForbidden
	}
	declarationID, err := canonicalid.Read(id)
	if err != nil {
		return document, ErrOperatorInvalidRequest
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := service.requireFreshNative(ctx, tx, actor, sessionID); err != nil {
			return err
		}
		var class, origin string
		var groupManaged bool
		err := tx.QueryRow(ctx, `SELECT d.id::text,r.id::text,d.identifier,d.declaration_type,d.declaration_class,d.origin,
   EXISTS (SELECT 1 FROM mdm_declaration_assignments a WHERE a.declaration_id=d.id AND a.cohort_workload_id IS NOT NULL)
   FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id AND r.declaration_id=d.id
   WHERE d.id=$1 AND d.archived_at IS NULL`, declarationID).Scan(&document.DeclarationID, &document.RevisionID, &document.Identifier, &document.Type, &class, &origin, &groupManaged)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrOperatorConflict
		}
		if err != nil {
			return ErrOperatorUnavailable
		}
		if groupManaged {
			return DocumentGroupManaged
		}
		admitted, open := documentAdmission(class, document.Type)
		if !admitted || origin != "operator" {
			return DocumentUnsupported
		}
		// Only after admission, fetch this exact selected revision. Never fetch
		// an unadmitted declaration body (or resolve an asset reference).
		// JSONB formatting expands compact admitted wire documents. Use the
		// existing report budget for readback, not the compact authoring bound.
		if err := tx.QueryRow(ctx, `SELECT payload FROM mdm_declaration_revisions WHERE id=$1 AND declaration_id=$2 AND octet_length(payload::text)<=$3`, document.RevisionID, declarationID, maxDeclarationBytes).Scan(&document.Payload); err != nil {
			return ErrOperatorUnavailable
		}
		if !json.Valid(document.Payload) {
			return ErrOperatorUnavailable
		}
		if class == "asset" {
			document.Payload, err = assetEditorPayload(ctx, tx, declarationID, document.Type, document.Payload)
			if errors.Is(err, ErrOperatorConflict) {
				return DocumentUnsupported
			}
			if err != nil {
				return err
			}
		} else if open {
			// Numbers stay tokens: one beyond the float64 range is legal here.
			decoder := json.NewDecoder(bytes.NewReader(document.Payload))
			decoder.UseNumber()
			var payload map[string]any
			if err := decoder.Decode(&payload); err != nil || payload == nil {
				return ErrOperatorUnavailable
			}
			// Private programme material is outside the ordinary editor. Even
			// the reason for refusing it must use the absent-document envelope.
			if nonPublicBetaProgramme(document.Type, payload) {
				return ErrOperatorConflict
			}
			if holdsMaskedMember(payload) {
				return DocumentProtectedValues
			}
		}
		return service.requireFreshNative(ctx, tx, actor, sessionID)
	})
	if err != nil {
		return ProductivityDocument{}, err
	}
	return document, nil
}

func assetEditorPayload(ctx context.Context, tx pgx.Tx, id uuid.UUID, kind string, raw []byte) ([]byte, error) {
	payload, err := decodeDeclarationPayload(raw)
	if err != nil {
		return nil, ErrOperatorConflict
	}
	authentication, _ := payload["Authentication"].(map[string]any)
	mode, _ := authentication["Type"].(string)
	if mode == "None" && kind == dataAssetType && publicDataAssetHost(payload, raw) != "" {
		return raw, nil
	}
	if mode != "MDM" {
		return nil, ErrOperatorConflict
	}
	// A hosted replacement needs the original file row. Check only existence;
	// do not load the file or use its stored digest or size.
	var hosted bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mdm_declaration_assets WHERE declaration_id=$1)`, id).Scan(&hosted); err != nil {
		return nil, ErrOperatorUnavailable
	}
	if !hosted {
		return nil, ErrOperatorConflict
	}
	reference, _ := payload["Reference"].(map[string]any)
	contentType, _ := reference["ContentType"].(string)
	media, _, err := mime.ParseMediaType(contentType)
	if err != nil || strings.Count(media, "/") != 1 || (assetstorage.IsCredential(kind) && !slices.Contains(schema.AssetContentTypes[kind]["Reference"], media)) {
		return nil, ErrOperatorConflict
	}
	selected := map[string]any{
		"Reference":      map[string]string{"ContentType": media},
		"Authentication": map[string]string{"Type": "MDM"},
	}
	if value, exists := payload["Accessible"]; exists {
		accessible, ok := value.(string)
		if !ok || (accessible != "Default" && accessible != "AfterFirstUnlock") {
			return nil, ErrOperatorConflict
		}
		selected["Accessible"] = accessible
	}
	return json.Marshal(selected)
}
