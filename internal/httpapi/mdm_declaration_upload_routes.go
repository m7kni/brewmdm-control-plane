package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// mdmDeclarationUploadPath carries a hosted asset file as raw bytes, for files
// larger than the JSON save can hold in its request budget.
const mdmDeclarationUploadPath = "/api/v1/mdm/declarations/upload"

// mdmDeclarationUploadSchema is the JSON save grammar without the inline
// file, protected values or deadline acknowledgements: the file travels as
// its own part, and those members never belong to an asset declaration.
var mdmDeclarationUploadSchema = strictObject{fields: map[string]strictRule{
	"declarationId": {kind: strictString}, "class": {kind: strictString}, "type": {kind: strictString},
	"identifier": {kind: strictString}, "payload": {kind: strictString}, "enrolmentIds": {kind: strictStringArray},
	"displayName": {kind: strictString},
}, required: required("class", "type", "identifier", "payload", "enrolmentIds")}

// upload saves an MDM-authenticated, file-backed asset declaration whose file
// is sent as multipart/form-data: a "declaration" part holding the save JSON,
// then one "file" part whose Content-Type is the asset's media type. It
// creates the declaration or, with declarationId, replaces its file under a
// new revision, exactly as the JSON save does. Authority is checked before
// the body is read, so an unauthorised request never streams a file.
func (routes mdmDeclarationRoutes) upload(writer http.ResponseWriter, request *http.Request) {
	boundary, ok := routes.validUpload(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	key, keyOK := routes.idempotencyKey(request)
	if !keyOK {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.authorize(writer, request)
	if !ok {
		return
	}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	// Allow the largest file plus the existing JSON ingress budget for
	// metadata and multipart framing, including preamble and epilogue.
	maximumBody := int64(limits.DeclarationArchiveAssetBytes) + int64(browserauth.BrowserAuthOuterIngressBytes) // #nosec G115 -- the limits reader keeps asset sizes below MaxInt32.
	if request.ContentLength > maximumBody {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	body := http.MaxBytesReader(writer, request.Body, maximumBody)
	input, ok := readDeclarationUpload(body, boundary, request.ContentLength)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	result, err := routes.config.Service.Save(request.Context(), session, input, key)
	routes.writeResult(writer, result, err)
}

func (routes mdmDeclarationRoutes) validUpload(request *http.Request) (string, bool) {
	if request == nil || request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || request.Body == nil ||
		!ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") ||
		!ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Encoding") {
		return "", false
	}
	contentType, ok := exactSingletonHeaderValue(request, "Content-Type")
	if !ok {
		return "", false
	}
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != "multipart/form-data" || len(params) != 1 || params["boundary"] == "" {
		return "", false
	}
	return params["boundary"], true
}

// readDeclarationUpload reads exactly the declaration part and then the file
// part. The declaration keeps the JSON request budget; the file may be as
// large as its type and media type allow, and nothing may follow it.
func readDeclarationUpload(body io.Reader, boundary string, declaredLength int64) (declarative.OperatorSaveRequest, bool) {
	fail := func() (declarative.OperatorSaveRequest, bool) { return declarative.OperatorSaveRequest{}, false }
	budget := int64(browserauth.BrowserAuthOuterIngressBytes)
	parts := multipart.NewReader(body, boundary)
	metadata, err := parts.NextRawPart()
	if err != nil || metadata.FormName() != "declaration" || metadata.FileName() != "" || len(metadata.Header.Values("Content-Transfer-Encoding")) != 0 {
		return fail()
	}
	if media := metadata.Header.Values("Content-Type"); len(media) > 1 || (len(media) == 1 && media[0] != "application/json") {
		return fail()
	}
	raw, err := io.ReadAll(io.LimitReader(metadata, budget+1))
	if err != nil || int64(len(raw)) > budget {
		return fail()
	}
	limits, err := adminapi.CohortLimitsV1()
	if err != nil || validateRawJSONEncoding(raw) != nil || uniqueCohortJSON(json.NewDecoder(bytes.NewReader(raw)), 0, limits.Rules) != nil {
		return fail()
	}
	fields, err := decodeStrictObject(raw, mdmDeclarationUploadSchema)
	if err != nil {
		return fail()
	}
	input, ok := declarationSaveFields(fields)
	if !ok || input.DeclarationClass != "asset" || declarative.InlineAssetType(input.DeclarationType) ||
		declarative.RequestsPublicDataAsset(input.DeclarationClass, input.DeclarationType, input.Payload) ||
		(input.DeclarationID == "" && len(input.EnrolmentIDs) == 0) {
		return fail()
	}
	file, err := parts.NextRawPart()
	if err != nil || file.FormName() != "file" || file.FileName() == "" || len(file.Header.Values("Content-Transfer-Encoding")) != 0 {
		return fail()
	}
	media := file.Header.Values("Content-Type")
	if len(media) != 1 || !validMDMDeclarationAssetContentType(media[0]) {
		return fail()
	}
	limit := int64(declarative.MaximumAssetBytes(input.DeclarationType, media[0]))
	var content bytes.Buffer
	if declaredLength > 0 {
		content.Grow(int(min(declaredLength, limit+1)))
	}
	if _, err := content.ReadFrom(io.LimitReader(file, limit+1)); err != nil || content.Len() == 0 || int64(content.Len()) > limit {
		return fail()
	}
	if _, err := parts.NextRawPart(); !errors.Is(err, io.EOF) {
		return fail()
	}
	// The multipart parser stops at the closing boundary. Consume the
	// remaining bounded stream so a chunked epilogue cannot escape the cap.
	if _, err := io.Copy(io.Discard, body); err != nil {
		return fail()
	}
	input.Asset = &declarative.OperatorAssetInput{ContentType: media[0], Content: content.Bytes()}
	return input, true
}
