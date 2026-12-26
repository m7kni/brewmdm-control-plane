package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

// ServiceCAPublication serves the built-in service CA's public material on the
// device origin (#2948): each issuing CA's CRL and certificate, the URLs every
// certificate it signs names. Devices, RADIUS servers and other relying parties
// fetch them without credentials, as with any CA's distribution points.
type ServiceCAPublication interface {
	ServeSCEP(http.ResponseWriter, *http.Request)
	ServeACME(http.ResponseWriter, *http.Request)
	IssuerCertificate(context.Context, string) ([]byte, error)
	CRL(context.Context, string) ([]byte, error)
}

// serviceCAPublicationCache lets relying parties and caches hold a response
// briefly. A revocation re-signs the CRL at once, so the delay a relying party
// sees is this age at most.
const serviceCAPublicationCache = "public, max-age=300"

type serviceCAPublicationHandler struct {
	source ServiceCAPublication
	crl    bool
}

func (handler serviceCAPublicationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		serviceCAPublicationFailure(w, http.StatusNotFound)
		return
	}
	id := chi.URLParam(r, "issuerId")
	var body []byte
	var err error
	contentType := "application/pkix-cert"
	if handler.crl {
		contentType = "application/pkix-crl"
		body, err = handler.source.CRL(r.Context(), id)
	} else {
		body, err = handler.source.IssuerCertificate(r.Context(), id)
	}
	switch {
	case errors.Is(err, servicecert.ErrNotFound):
		serviceCAPublicationFailure(w, http.StatusNotFound)
		return
	case err != nil || len(body) == 0:
		serviceCAPublicationFailure(w, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", serviceCAPublicationCache)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func serviceCAPublicationFailure(w http.ResponseWriter, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
}

// limitedServiceCA serves the service issuer's ACME behind its admission.
type limitedServiceCA struct {
	ServiceCAPublication
	acme http.Handler
}

func (source limitedServiceCA) ServeACME(w http.ResponseWriter, r *http.Request) {
	source.acme.ServeHTTP(w, r)
}

// mountServiceCAPublication mounts service issuance and distribution points. Their paths are the
// servicecert constants the certificates name; the device host gate admits
// exactly these shapes with a canonical issuing CA id.
func mountServiceCAPublication(router chi.Router, source ServiceCAPublication) {
	acme := http.HandlerFunc(source.ServeACME)
	router.Method("GET", enrol.ServiceACMEPath+"directory", acme)
	router.Method("GET", enrol.ServiceACMEPath+"new-nonce", acme)
	router.Method("HEAD", enrol.ServiceACMEPath+"new-nonce", acme)
	router.Method("POST", enrol.ServiceACMEPath+"new-account", acme)
	router.Method("POST", enrol.ServiceACMEPath+"new-order", acme)
	router.Method("POST", enrol.ServiceACMEPath+"account/{acmeId}", acme)
	router.Method("POST", enrol.ServiceACMEPath+"account/{acmeId}/orders", acme)
	router.Method("POST", enrol.ServiceACMEPath+"order/{acmeId}", acme)
	router.Method("POST", enrol.ServiceACMEPath+"authz/{acmeId}", acme)
	router.Method("POST", enrol.ServiceACMEPath+"chall/{acmeId}", acme)
	router.Method("POST", enrol.ServiceACMEPath+"order/{acmeId}/finalize", acme)
	router.Method("POST", enrol.ServiceACMEPath+"cert/{acmeId}", acme)
	router.Get(servicecert.ServiceSCEPPath, source.ServeSCEP)
	router.Post(servicecert.ServiceSCEPPath, source.ServeSCEP)
	router.Method(http.MethodGet, "/mdm/v1/service-ca/issuers/{issuerId}/crl", serviceCAPublicationHandler{source: source, crl: true})
	router.Method(http.MethodGet, "/mdm/v1/service-ca/issuers/{issuerId}/certificate", serviceCAPublicationHandler{source: source})
}

// serviceCAPublicPath reports whether path is one issuing CA's CRL or
// certificate path with a canonical id.
func serviceCAPublicPath(path string) bool {
	rest, ok := strings.CutPrefix(path, servicecert.ServiceCAIssuerPathPrefix)
	if !ok {
		return false
	}
	for _, suffix := range []string{servicecert.ServiceCACRLSuffix, servicecert.ServiceCACertificateSuffix} {
		if id, ok := strings.CutSuffix(rest, suffix); ok {
			_, valid := servicecert.ParseIssuerID(id)
			return valid
		}
	}
	return false
}
