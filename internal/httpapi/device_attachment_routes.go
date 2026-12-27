package httpapi

import (
	"errors"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

const attachmentMultipartOverheadBytes = 64 << 10

func (routes deviceDetailsRoutes) listAttachments(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	session, deviceID, ok := routes.getSessionAndDevice(writer, request)
	if !ok {
		return
	}
	result, err := routes.service.ListAttachments(request.Context(), session, deviceID)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusOK, result)
}

func (routes deviceDetailsRoutes) downloadAttachment(writer http.ResponseWriter, request *http.Request) {
	if request.URL.RawQuery != "" {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	attachmentID := chi.URLParam(request, "attachmentId")
	if !canonicalid.Valid(attachmentID) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	session, deviceID, ok := routes.getSessionAndDevice(writer, request)
	if !ok {
		return
	}
	item, err := routes.service.ReadAttachment(request.Context(), session, deviceID, attachmentID)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": item.FileName})
	if disposition == "" {
		disposition = "attachment"
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", item.MediaType)
	writer.Header().Set("Content-Disposition", disposition)
	writer.Header().Set("Content-Length", strconv.FormatInt(item.ByteSize, 10))
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusOK)
	// #nosec G705 -- stored device attachment downloaded with nosniff and attachment disposition.
	_, _ = writer.Write(item.Content)
}

func (routes deviceDetailsRoutes) uploadAttachment(writer http.ResponseWriter, request *http.Request) {
	boundary, ok := routes.validAttachmentUpload(request)
	if !ok {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(deviceID) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	upload, status, ok := readDeviceAttachmentUpload(writer, request, boundary, routes.attachmentBytes)
	if !ok {
		routes.failure(writer, status)
		return
	}
	created, err := routes.service.AddAttachment(request.Context(), session, deviceID, upload)
	if err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	routes.json(writer, http.StatusCreated, created)
}

func (routes deviceDetailsRoutes) removeAttachment(writer http.ResponseWriter, request *http.Request) {
	if !routes.validAttachmentDelete(request) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	attachmentID := chi.URLParam(request, "attachmentId")
	if !canonicalid.Valid(deviceID) || !canonicalid.Valid(attachmentID) {
		routes.failure(writer, http.StatusBadRequest)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.service.RemoveAttachment(request.Context(), session, deviceID, attachmentID); err != nil {
		routes.serviceFailure(writer, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (routes deviceDetailsRoutes) validAttachmentUpload(request *http.Request) (string, bool) {
	if request == nil || request.Method != http.MethodPost || request.URL == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || request.Body == nil || request.Body == http.NoBody ||
		!ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") ||
		!ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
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

func (routes deviceDetailsRoutes) validAttachmentDelete(request *http.Request) bool {
	return request != nil && request.Method == http.MethodDelete && request.URL != nil && request.URL.RawQuery == "" && !request.URL.ForceQuery &&
		ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) &&
		ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") &&
		ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") &&
		!headerPresent(request, "Content-Type") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key")
}

func readDeviceAttachmentUpload(writer http.ResponseWriter, request *http.Request, boundary string, maxBytes uint64) (devicemeta.AttachmentUpload, int, bool) {
	if maxBytes == 0 || maxBytes >= uint64(math.MaxInt64)-attachmentMultipartOverheadBytes {
		return devicemeta.AttachmentUpload{}, http.StatusRequestEntityTooLarge, false
	}
	limit := int64(maxBytes) // #nosec G115 -- bounded below MaxInt64 above.
	if request.ContentLength > limit+attachmentMultipartOverheadBytes {
		return devicemeta.AttachmentUpload{}, http.StatusRequestEntityTooLarge, false
	}
	body := http.MaxBytesReader(writer, request.Body, limit+attachmentMultipartOverheadBytes)
	parts := multipart.NewReader(body, boundary)
	part, err := parts.NextRawPart()
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return devicemeta.AttachmentUpload{}, http.StatusRequestEntityTooLarge, false
		}
		return devicemeta.AttachmentUpload{}, http.StatusBadRequest, false
	}
	if part.FormName() != "file" || part.FileName() == "" || len(part.Header.Values("Content-Transfer-Encoding")) != 0 {
		return devicemeta.AttachmentUpload{}, http.StatusBadRequest, false
	}
	mediaType := ""
	if values := part.Header.Values("Content-Type"); len(values) > 1 {
		return devicemeta.AttachmentUpload{}, http.StatusBadRequest, false
	} else if len(values) == 1 {
		mediaType = values[0]
	}
	content, err := io.ReadAll(io.LimitReader(part, limit+1))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return devicemeta.AttachmentUpload{}, http.StatusRequestEntityTooLarge, false
		}
		return devicemeta.AttachmentUpload{}, http.StatusBadRequest, false
	}
	if uint64(len(content)) > maxBytes {
		return devicemeta.AttachmentUpload{}, http.StatusRequestEntityTooLarge, false
	}
	if _, err := parts.NextRawPart(); !errors.Is(err, io.EOF) {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return devicemeta.AttachmentUpload{}, http.StatusRequestEntityTooLarge, false
		}
		return devicemeta.AttachmentUpload{}, http.StatusBadRequest, false
	}
	return devicemeta.AttachmentUpload{
		FileName:  part.FileName(),
		MediaType: mediaType,
		Content:   content,
	}, 0, true
}
