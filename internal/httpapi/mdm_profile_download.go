package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

const mdmAssignmentDownloadPath = "/api/v1/mdm/profiles/enrolments/{enrolmentId}/assignments/{assignmentId}/revisions/{revision}/profiles/{profileId}/mobileconfig"
const mdmProfileDownloadPath = "/api/v1/mdm/profiles/enrolments/{enrolmentId}/deliveries/{deliveryId}/mobileconfig"
const mdmSavedProfileDownloadPath = "/api/v1/mdm/profiles/revisions/{profileId}/mobileconfig"
const mdmSystemExtensionsRevisionDownloadPath = "/api/v1/mdm/profile-editors/sysext/{documentId}/revisions/{revisionId}/mobileconfig"
const mdmPPPCRevisionDownloadPath = mdmPPPCEditorPath + "/{documentId}/revisions/{revisionId}/mobileconfig"
const mdmFileVaultRevisionDownloadPath = "/api/v1/mdm/profile-editors/filevault/{documentId}/revisions/{revisionId}/mobileconfig"
const mobileconfigContentType = "application/x-apple-aspen-config"

type mdmProfileDownloadService interface {
	DownloadDelivery(context.Context, auth.Session, string, string) (profiles.Download, error)
}

func (routes mdmProfileRoutes) downloadDelivery(w http.ResponseWriter, r *http.Request) {
	enrolment, delivery := chi.URLParam(r, "enrolmentId"), chi.URLParam(r, "deliveryId")
	if !validOwnerOrAgentGET(r, routes.config.ExpectedOrigin) || !canonicalid.Valid(enrolment) || !canonicalid.Valid(delivery) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(mdmProfileDownloadService)
	if !ok {
		writeFailure(w, FailureSet{Dependency: errors.New("profile download unavailable")})
		return
	}
	profile, err := service.DownloadDelivery(r.Context(), session, enrolment, delivery)
	switch {
	case errors.Is(err, profiles.ErrNotFound):
		writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "not-found"})
		return
	case err != nil:
		routes.writeFailure(w, err)
		return
	}
	defer clear(profile.Bytes)
	writeProfileAttachment(w, profile)
}

type mdmSavedProfileDownloadService interface {
	DownloadSavedProfile(context.Context, auth.Session, string, bool) (profiles.Download, error)
}

func (routes mdmProfileRoutes) downloadSavedProfile(w http.ResponseWriter, r *http.Request) {
	profileID := chi.URLParam(r, "profileId")
	if !validOwnerOrAgentGET(r, routes.config.ExpectedOrigin) || !canonicalid.Valid(profileID) {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(mdmSavedProfileDownloadService)
	if !ok {
		writeFailure(w, FailureSet{Dependency: errors.New("profile download unavailable")})
		return
	}
	profile, err := service.DownloadSavedProfile(r.Context(), session, profileID, routes.config.FileVaultEscrowEnabled)
	switch {
	case errors.Is(err, profiles.ErrNotFound):
		writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "not-found"})
	case err != nil:
		routes.writeFailure(w, err)
	default:
		writeProfileAttachment(w, profile)
	}
}

type mdmEditorRevisionDownloadService interface {
	DownloadEditorRevision(context.Context, auth.Session, string, string, string) (profiles.Download, error)
}

func (routes mdmProfileRoutes) mountEditorRevisionDownload(router chi.Router, path, kind string) {
	service, ok := routes.config.Service.(mdmEditorRevisionDownloadService)
	if !ok {
		return
	}
	router.Method(http.MethodGet, path, agentOperation{authz.OperationsRead, func(w http.ResponseWriter, r *http.Request) {
		document, revision := chi.URLParam(r, "documentId"), chi.URLParam(r, "revisionId")
		if !validOwnerOrAgentGET(r, routes.config.ExpectedOrigin) || !canonicalid.Valid(document) || !canonicalid.Valid(revision) {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		session, ok := routes.browser.authorizeRequest(w, r)
		if !ok {
			return
		}
		profile, err := service.DownloadEditorRevision(r.Context(), session, kind, document, revision)
		switch {
		case errors.Is(err, profiles.ErrNotFound):
			writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "not-found"})
		case err != nil:
			routes.writeFailure(w, err)
		default:
			writeProfileAttachment(w, profile)
		}
	}})
}

func writeProfileAttachment(w http.ResponseWriter, profile profiles.Download) {
	w.Header().Set("Content-Type", mobileconfigContentType)
	w.Header().Set("Content-Disposition", profileDownloadDisposition(profile.DisplayName))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(profile.Bytes)))
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- the stored bytes are a nosniff attachment, not rendered content.
	_, _ = w.Write(profile.Bytes)
}

func profileDownloadDisposition(displayName string) string {
	fallback := profileDownloadFilename(displayName, true)
	preferred := profileDownloadFilename(displayName, false)
	disposition := `attachment; filename="` + fallback + `"`
	if preferred != fallback {
		disposition += "; filename*=UTF-8''" + url.PathEscape(preferred)
	}
	return disposition
}

// Keep letters, numbers and combining marks, never a path, control character
// or caller-supplied extension. Bound the stem in bytes for file systems.
func profileDownloadFilename(displayName string, asciiOnly bool) string {
	const maxStemBytes = 64
	var stem strings.Builder
	separator := false
	for _, char := range displayName {
		if (asciiOnly && char > unicode.MaxASCII) || (!unicode.IsLetter(char) && !unicode.IsNumber(char) && !unicode.IsMark(char)) {
			separator = true
			continue
		}
		width := utf8.RuneLen(char)
		separate := separator && stem.Len() != 0
		if separate {
			width++
		}
		if stem.Len()+width > maxStemBytes {
			break
		}
		if separate {
			stem.WriteByte('-')
		}
		stem.WriteRune(char)
		separator = false
	}
	if stem.Len() == 0 {
		return "profile.mobileconfig"
	}
	return "profile-" + stem.String() + ".mobileconfig"
}

type mdmAssignmentDownloadService interface {
	AssignmentDownloads(context.Context, auth.Session, string, []profiles.Delivery) ([]profiles.AssignmentDownload, error)
	DownloadAssignment(context.Context, auth.Session, string, string, int64, string) (profiles.Download, error)
}

func (routes mdmProfileRoutes) downloadAssignment(w http.ResponseWriter, r *http.Request) {
	enrolment, assignment, profile := chi.URLParam(r, "enrolmentId"), chi.URLParam(r, "assignmentId"), chi.URLParam(r, "profileId")
	value := chi.URLParam(r, "revision")
	revision, err := strconv.ParseInt(value, 10, 64)
	if !validOwnerOrAgentGET(r, routes.config.ExpectedOrigin) || !canonicalid.Valid(enrolment) || !canonicalid.Valid(assignment) || !canonicalid.Valid(profile) || err != nil || revision < 1 || strconv.FormatInt(revision, 10) != value {
		writeFailure(w, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(w, r)
	if !ok {
		return
	}
	service, ok := routes.config.Service.(mdmAssignmentDownloadService)
	if !ok {
		writeFailure(w, FailureSet{Dependency: errors.New("profile assignment download unavailable")})
		return
	}
	file, err := service.DownloadAssignment(r.Context(), session, enrolment, assignment, revision, profile)
	if errors.Is(err, profiles.ErrNotFound) {
		writeNoStoreJSON(w, http.StatusNotFound, map[string]string{"error": "not-found"})
		return
	}
	if err != nil {
		routes.writeFailure(w, err)
		return
	}
	defer clear(file.Bytes)
	writeProfileAttachment(w, file)
}
