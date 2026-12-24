package httpapi

import (
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func catalogueUploadBody(request *http.Request, ready func() bool) (io.Reader, func()) {
	source := request.Body
	if checked, ok := source.(*sessionCheckedBody); ok {
		// Both callers have checked the session.
		source = checked.ReadCloser
	}
	if body, ok := source.(*deadlineBody); ok {
		reader := &catalogueUploadReader{body: body, allowance: catalogueUploadAllowance(request.ContentLength), ready: ready}
		return reader, func() {
			if reader.extended && !body.cleared.Load() {
				_ = body.controller.SetReadDeadline(body.deadline)
			}
		}
	}
	return request.Body, func() {}
}

func (routes mdmPackageCatalogueRoutes) inspectPackage(w http.ResponseWriter, r *http.Request) {
	digest, valid := contentDigest(r)
	if !valid || !routes.validMutation(r, "application/octet-stream") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	body, restore := catalogueUploadBody(r, nil)
	defer restore()
	preview, err := routes.config.Service.InspectPackage(r.Context(), session, body, r.ContentLength, digest)
	if err != nil {
		routes.failure(w, err)
		return
	}
	writeNoStoreJSON(w, http.StatusOK, preview)
}

var intakeSchema = strictObject{fields: map[string]strictRule{
	"displayName": {kind: strictString}, "targetBundleIdentifier": {kind: strictString},
	"targetVersionField": {kind: strictString}, "packageSha256": {kind: strictString},
}, required: required("displayName", "targetBundleIdentifier", "targetVersionField", "packageSha256")}

// Keep the ordinary deadline and JSON ingress bound until the envelope is read.
// Only the authorised service can start the larger file upload allowance.
type intakeEnvelope struct {
	body   io.Reader
	prefix *io.LimitedReader
}

func (e *intakeEnvelope) Read(p []byte) (int, error) {
	if e.prefix != nil {
		return e.prefix.Read(p)
	}
	return e.body.Read(p)
}

func (routes mdmPackageCatalogueRoutes) createFromPackage(w http.ResponseWriter, r *http.Request) {
	contentType, _ := exactSingletonHeaderValue(r, "Content-Type")
	media, params, err := mime.ParseMediaType(contentType)
	if err != nil || media != "multipart/form-data" || len(params) != 1 || params["boundary"] == "" || r.Body == nil ||
		!routes.validMutation(r, contentType) || headerPresent(r, "Content-Digest") {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	envelope := &intakeEnvelope{}
	body, restore := catalogueUploadBody(r, func() bool { return envelope.prefix == nil })
	defer restore()
	envelope.body, envelope.prefix = body, &io.LimitedReader{R: body, N: int64(browserauth.BrowserAuthOuterIngressBytes)}
	parts := multipart.NewReader(envelope, params["boundary"])
	input, part, err := parseIntake(parts)
	if err != nil {
		routes.failure(w, err)
		return
	}
	envelope.prefix = nil
	item, created, err := routes.config.Service.CreateItemFromPackage(r.Context(), session, input, part)
	if err != nil {
		routes.failure(w, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeNoStoreJSON(w, status, item)
}

func parseIntake(parts *multipart.Reader) (pkgcatalogue.PackageIntake, io.Reader, error) {
	var input pkgcatalogue.PackageIntake
	metadata, err := parts.NextRawPart()
	if err != nil || metadata.FormName() != "metadata" || metadata.FileName() != "" || len(metadata.Header.Values("Content-Transfer-Encoding")) != 0 {
		return input, nil, pkgcatalogue.ErrInvalid
	}
	raw, err := io.ReadAll(metadata) // Bounded by the shared envelope reader.
	if err != nil {
		return input, nil, pkgcatalogue.ErrInvalid
	}
	fields, err := decodeStrictObject(raw, intakeSchema)
	if err != nil {
		return input, nil, pkgcatalogue.ErrInvalid
	}
	var digest string
	for key, dest := range map[string]*string{"displayName": &input.DisplayName, "targetBundleIdentifier": &input.Target.BundleIdentifier, "targetVersionField": &input.Target.VersionField, "packageSha256": &digest} {
		value, valid := decodeJSONString(fields[key])
		if !valid {
			return input, nil, pkgcatalogue.ErrInvalid
		}
		*dest = value
	}
	var valid bool
	input.SHA256, valid = catalogueDigest(digest)
	if !valid {
		return input, nil, pkgcatalogue.ErrInvalid
	}
	part, err := parts.NextRawPart()
	if err != nil || part.FormName() != "package" || part.FileName() == "" || len(part.Header.Values("Content-Transfer-Encoding")) != 0 {
		return input, nil, pkgcatalogue.ErrInvalid
	}
	return input, lastIntakePart{part, parts}, nil
}

type lastIntakePart struct {
	file     *multipart.Part
	envelope *multipart.Reader
}

func (part lastIntakePart) Read(p []byte) (int, error) {
	n, err := part.file.Read(p)
	if err == nil {
		return n, nil
	}
	if !errors.Is(err, io.EOF) {
		return n, pkgcatalogue.ErrInvalid
	}
	if _, err := part.envelope.NextRawPart(); !errors.Is(err, io.EOF) {
		return n, pkgcatalogue.ErrInvalid
	}
	return n, io.EOF
}
