package httpapi

import "net/http"

// definitions lists the reviewed definition files and the packages admitted
// for them.
func (routes mdmPackageCatalogueRoutes) definitions(writer http.ResponseWriter, request *http.Request) {
	if !routes.validRead(request, "") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ReadDefinitions(request.Context(), session)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

// admitDefinitions streams one signed files-only package to the verifier.
func (routes mdmPackageCatalogueRoutes) admitDefinitions(writer http.ResponseWriter, request *http.Request) {
	declared, valid := contentDigest(request)
	if !valid || !routes.validMutation(request, "application/octet-stream") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	body, restore := catalogueUploadBody(request, nil)
	defer restore()
	result, created, err := routes.config.Service.AdmitDefinitions(request.Context(), session, body, request.ContentLength, declared)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeNoStoreJSON(writer, status, result)
}

func (routes mdmPackageCatalogueRoutes) approveDefinitions(writer http.ResponseWriter, request *http.Request) {
	session, item, revision, digest, ok := routes.approvalRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Service.ApproveDefinitions(request.Context(), session, item, revision, digest)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}
