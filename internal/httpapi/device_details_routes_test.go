package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemeta"
)

const detailsPartFixture = "0c7d3f2e-5b1a-4c8d-9e6f-7a8b9c0d1e2f"

type detailsServiceStub struct {
	logicalName    *string
	previewed, key string
	applied        devicemeta.ImportInput
	set            devicemeta.DetailsInput
	tags           devicemeta.TagsInput
	upload         devicemeta.AttachmentUpload
	removedID      string
	after          *string
	err            error
}

func (stub *detailsServiceStub) ReadDetails(_ context.Context, _ auth.Session, deviceID string) (devicemeta.DeviceDetails, error) {
	return devicemeta.DeviceDetails{DeviceID: deviceID, AppleBusiness: devicemeta.AppleBusinessFacts{State: devicemeta.AppleBusinessNotConfigured}}, stub.err
}

func (stub *detailsServiceStub) SetLogicalName(_ context.Context, _ auth.Session, deviceID, key string, name *string) (devicemeta.MutationReceipt, error) {
	stub.key, stub.logicalName = key, name
	return devicemeta.MutationReceipt{Action: "details.set", DeviceID: deviceID, SubjectID: deviceID, RecordedAt: time.Now().UTC()}, stub.err
}

func (stub *detailsServiceStub) SetDetails(_ context.Context, _ auth.Session, deviceID, key string, input devicemeta.DetailsInput) (devicemeta.MutationReceipt, error) {
	stub.key, stub.set = key, input
	return devicemeta.MutationReceipt{Action: "details.set", DeviceID: deviceID, SubjectID: deviceID, RecordedAt: time.Now().UTC()}, stub.err
}

func (stub *detailsServiceStub) ExportDetails(context.Context, auth.Session) ([]byte, error) {
	return []byte("serialNumber,deviceName\n"), stub.err
}

func (stub *detailsServiceStub) ExportDetailsPart(_ context.Context, _ auth.Session, after string) (devicemeta.ExportPart, error) {
	stub.after = &after
	part := devicemeta.ExportPart{Document: []byte("serialNumber,custodian\n")}
	if after == "" {
		part.Next = detailsPartFixture
	}
	return part, stub.err
}

func (stub *detailsServiceStub) PreviewImport(_ context.Context, _ auth.Session, document string) (devicemeta.ImportPreview, error) {
	stub.previewed = document
	return devicemeta.ImportPreview{Rows: []devicemeta.ImportRow{}}, stub.err
}

func (stub *detailsServiceStub) ApplyImport(_ context.Context, _ auth.Session, key string, input devicemeta.ImportInput) (devicemeta.ImportReceipt, error) {
	stub.key, stub.applied = key, input
	return devicemeta.ImportReceipt{ImportID: "5d6f7a4e-6d5c-4f3c-9c9b-1d2e3f405162"}, stub.err
}

func (stub *detailsServiceStub) ChangeTags(_ context.Context, _ auth.Session, input devicemeta.TagsInput) (devicemeta.TagsReceipt, error) {
	stub.tags = input
	return devicemeta.TagsReceipt{Changed: int64(len(input.DeviceIDs)), RecordedAt: time.Now().UTC()}, stub.err
}

func (stub *detailsServiceStub) ListAttachments(_ context.Context, _ auth.Session, deviceID string) (devicemeta.AttachmentList, error) {
	return devicemeta.AttachmentList{
		DeviceID: deviceID,
		Items: []devicemeta.Attachment{{
			ID:               detailsPartFixture,
			DeviceID:         deviceID,
			FileName:         "receipt.pdf",
			MediaType:        "application/pdf",
			ByteSize:         4,
			SHA256:           strings.Repeat("a", 64),
			UploadedByUserID: deviceID,
			UploadedAt:       time.Now().UTC(),
		}},
		MaximumAttachmentBytes: 1024,
		MaximumPerDevice:       50,
	}, stub.err
}

func (stub *detailsServiceStub) ReadAttachment(_ context.Context, _ auth.Session, deviceID, attachmentID string) (devicemeta.AttachmentContent, error) {
	return devicemeta.AttachmentContent{
		Attachment: devicemeta.Attachment{
			ID:               attachmentID,
			DeviceID:         deviceID,
			FileName:         "receipt.pdf",
			MediaType:        "application/pdf",
			ByteSize:         4,
			SHA256:           strings.Repeat("a", 64),
			UploadedByUserID: deviceID,
			UploadedAt:       time.Now().UTC(),
		},
		Content: []byte("%PDF"),
	}, stub.err
}

func (stub *detailsServiceStub) AddAttachment(_ context.Context, _ auth.Session, deviceID string, input devicemeta.AttachmentUpload) (devicemeta.Attachment, error) {
	stub.upload = input
	return devicemeta.Attachment{
		ID:               detailsPartFixture,
		DeviceID:         deviceID,
		FileName:         input.FileName,
		MediaType:        "application/pdf",
		ByteSize:         int64(len(input.Content)),
		SHA256:           strings.Repeat("a", 64),
		UploadedByUserID: deviceID,
		UploadedAt:       time.Now().UTC(),
	}, stub.err
}

func (stub *detailsServiceStub) RemoveAttachment(_ context.Context, _ auth.Session, _, attachmentID string) error {
	stub.removedID = attachmentID
	return stub.err
}

func TestDeviceDetailsRoutes(t *testing.T) {
	t.Parallel()
	const device = "ef1c79cc-1c42-484a-9dc0-a63e133a2e32"
	digest := strings.Repeat("a", 64)
	for _, test := range []struct {
		name, method, path, body, key string
		err                           error
		status                        int
		check                         func(*testing.T, *detailsServiceStub, *httptest.ResponseRecorder)
	}{
		{name: "read", method: http.MethodGet, path: "/api/v1/devices/" + device + "/details", status: http.StatusOK},
		{name: "read refuses a query", method: http.MethodGet, path: "/api/v1/devices/" + device + "/details?x=1", status: http.StatusBadRequest},
		{name: "set", method: http.MethodPost, path: "/api/v1/devices/" + device + "/details", body: `{"assetTag":"A-1","department":null,"location":null}`, key: "set-key", status: http.StatusOK, check: func(t *testing.T, stub *detailsServiceStub, _ *httptest.ResponseRecorder) {
			if stub.key != "set-key" || stub.set.AssetTag == nil || *stub.set.AssetTag != "A-1" || stub.set.Department != nil {
				t.Fatalf("service saw %+v key %q", stub.set, stub.key)
			}
		}},
		{name: "set purchasing details", method: http.MethodPost, path: "/api/v1/devices/" + device + "/details", body: `{"purchaseDate":"2028-02-29","supplier":"Supplier fixture","orderNumber":"PO-TEST-1","warrantyEnd":null,"leaseEnd":"2030-03-01","price":"125.25"}`, key: "set-purchase-key", status: http.StatusOK, check: func(t *testing.T, stub *detailsServiceStub, _ *httptest.ResponseRecorder) {
			raw, err := json.Marshal(stub.set)
			if err != nil {
				t.Fatal(err)
			}
			var values map[string]*string
			if err := json.Unmarshal(raw, &values); err != nil {
				t.Fatal(err)
			}
			for field, want := range map[string]string{"purchaseDate": "2028-02-29", "supplier": "Supplier fixture", "orderNumber": "PO-TEST-1", "leaseEnd": "2030-03-01", "price": "125.25"} {
				if values[field] == nil || *values[field] != want {
					t.Errorf("%s did not reach metadata service", field)
				}
			}
			if value, ok := values["warrantyEnd"]; !ok || value != nil {
				t.Error("warrantyEnd should clear the field")
			}
		}},
		{name: "set just the logical name", method: http.MethodPost, path: "/api/v1/devices/" + device + "/details", body: `{"logicalName":"Studio"}`, key: "name-key", status: http.StatusOK, check: func(t *testing.T, stub *detailsServiceStub, _ *httptest.ResponseRecorder) {
			if stub.key != "name-key" || stub.logicalName == nil || *stub.logicalName != "Studio" {
				t.Fatal("logical name was not delivered to the name-only mutation")
			}
		}},
		{name: "refuse logical name mixed with explicit asset clear", method: http.MethodPost, path: "/api/v1/devices/" + device + "/details", body: `{"logicalName":"Studio","assetTag":null}`, key: "mixed-key", status: http.StatusBadRequest, check: func(t *testing.T, stub *detailsServiceStub, _ *httptest.ResponseRecorder) {
			if stub.key != "" {
				t.Fatal("mixed request reached a mutation capable of writing details, name, receipt and audit")
			}
		}},
		{name: "set refuses an unknown field", method: http.MethodPost, path: "/api/v1/devices/" + device + "/details", body: `{"custodian":"x"}`, key: "set-key", status: http.StatusBadRequest},
		{name: "export is a csv attachment", method: http.MethodGet, path: "/api/v1/device-details/export", status: http.StatusOK, check: func(t *testing.T, _ *detailsServiceStub, response *httptest.ResponseRecorder) {
			if response.Header().Get("Content-Type") != "text/csv; charset=utf-8" || !strings.HasPrefix(response.Header().Get("Content-Disposition"), "attachment;") || response.Body.String() != "serialNumber,deviceName\n" {
				t.Fatalf("export = %v %q", response.Header(), response.Body.String())
			}
		}},
		{name: "the first part names the next", method: http.MethodGet, path: "/api/v1/device-details/export?part=first", status: http.StatusOK, check: func(t *testing.T, stub *detailsServiceStub, response *httptest.ResponseRecorder) {
			if stub.after == nil || *stub.after != "" || response.Header().Get("X-BrewMDM-Device-Details-Next-Part") != detailsPartFixture || response.Header().Get("Content-Type") != "text/csv; charset=utf-8" || response.Body.String() != "serialNumber,custodian\n" {
				t.Fatalf("first part = %v %q", response.Header(), response.Body.String())
			}
		}},
		{name: "the last part names none", method: http.MethodGet, path: "/api/v1/device-details/export?part=" + detailsPartFixture, status: http.StatusOK, check: func(t *testing.T, stub *detailsServiceStub, response *httptest.ResponseRecorder) {
			if _, named := response.Header()["X-Brewmdm-Device-Details-Next-Part"]; stub.after == nil || *stub.after != detailsPartFixture || named {
				t.Fatalf("last part = %v", response.Header())
			}
		}},
		{name: "a whole export names no part", method: http.MethodGet, path: "/api/v1/device-details/export", status: http.StatusOK, check: func(t *testing.T, stub *detailsServiceStub, response *httptest.ResponseRecorder) {
			if _, named := response.Header()["X-Brewmdm-Device-Details-Next-Part"]; stub.after != nil || named {
				t.Fatalf("whole export = %v", response.Header())
			}
		}},
		{name: "export refuses an empty part", method: http.MethodGet, path: "/api/v1/device-details/export?part=", status: http.StatusBadRequest},
		{name: "export refuses two parts", method: http.MethodGet, path: "/api/v1/device-details/export?part=first&part=first", status: http.StatusBadRequest},
		{name: "export refuses another query", method: http.MethodGet, path: "/api/v1/device-details/export?part=first&x=1", status: http.StatusBadRequest},
		{name: "export refuses an unreadable query", method: http.MethodGet, path: "/api/v1/device-details/export?part=first&%zz", status: http.StatusBadRequest},
		{name: "a fleet no single file takes is 409", method: http.MethodGet, path: "/api/v1/device-details/export", err: devicemeta.ErrExportTooLarge, status: http.StatusConflict},
		{name: "a part after nothing known is 400", method: http.MethodGet, path: "/api/v1/device-details/export?part=x", err: devicemeta.ErrInvalidInput, status: http.StatusBadRequest},
		{name: "preview", method: http.MethodPost, path: "/api/v1/device-details/import/preview", body: `{"csv":"serialNumber,notes\nA,b\n"}`, status: http.StatusOK, check: func(t *testing.T, stub *detailsServiceStub, _ *httptest.ResponseRecorder) {
			if stub.previewed != "serialNumber,notes\nA,b\n" {
				t.Fatalf("service saw %q", stub.previewed)
			}
		}},
		{name: "preview refuses an idempotency key", method: http.MethodPost, path: "/api/v1/device-details/import/preview", body: `{"csv":""}`, key: "key", status: http.StatusBadRequest},
		{name: "apply", method: http.MethodPost, path: "/api/v1/device-details/import", body: `{"csv":"x","planDigest":"` + digest + `"}`, key: "apply-key", status: http.StatusOK, check: func(t *testing.T, stub *detailsServiceStub, _ *httptest.ResponseRecorder) {
			if stub.key != "apply-key" || stub.applied != (devicemeta.ImportInput{CSV: "x", PlanDigest: digest}) {
				t.Fatalf("service saw %+v key %q", stub.applied, stub.key)
			}
		}},
		{name: "apply needs an idempotency key", method: http.MethodPost, path: "/api/v1/device-details/import", body: `{"csv":"x","planDigest":"` + digest + `"}`, status: http.StatusBadRequest},
		{name: "stale plan is 409", method: http.MethodPost, path: "/api/v1/device-details/import", body: `{"csv":"x","planDigest":"` + digest + `"}`, key: "apply-key", err: devicemeta.ErrConflict, status: http.StatusConflict},
		{name: "change tags", method: http.MethodPost, path: "/api/v1/device-tags", body: `{"deviceIds":["` + device + `"],"add":["loan pool"],"remove":[]}`, status: http.StatusOK, check: func(t *testing.T, stub *detailsServiceStub, _ *httptest.ResponseRecorder) {
			if len(stub.tags.DeviceIDs) != 1 || stub.tags.DeviceIDs[0] != device || len(stub.tags.Add) != 1 || stub.tags.Add[0] != "loan pool" || len(stub.tags.Remove) != 0 {
				t.Fatalf("service saw %+v", stub.tags)
			}
		}},
		{name: "change tags refuses an idempotency key", method: http.MethodPost, path: "/api/v1/device-tags", body: `{"deviceIds":["` + device + `"],"add":["a"],"remove":[]}`, key: "key", status: http.StatusBadRequest},
		{name: "change tags refuses an unknown field", method: http.MethodPost, path: "/api/v1/device-tags", body: `{"deviceIds":["` + device + `"],"add":["a"],"remove":[],"extra":1}`, status: http.StatusBadRequest},
		{name: "change tags for a missing device is 404", method: http.MethodPost, path: "/api/v1/device-tags", body: `{"deviceIds":["` + device + `"],"add":["a"],"remove":[]}`, err: devicemeta.ErrNotFound, status: http.StatusNotFound},
		{name: "list attachments", method: http.MethodGet, path: "/api/v1/devices/" + device + "/attachments", status: http.StatusOK},
		{name: "list attachments refuses query", method: http.MethodGet, path: "/api/v1/devices/" + device + "/attachments?x=1", status: http.StatusBadRequest},
		{name: "download attachment", method: http.MethodGet, path: "/api/v1/devices/" + device + "/attachments/" + detailsPartFixture + "/content", status: http.StatusOK, check: func(t *testing.T, _ *detailsServiceStub, response *httptest.ResponseRecorder) {
			if response.Header().Get("Content-Type") != "application/pdf" || !strings.Contains(response.Header().Get("Content-Disposition"), "receipt.pdf") || response.Header().Get("X-Content-Type-Options") != "nosniff" || response.Body.String() != "%PDF" {
				t.Fatalf("download = %v %q", response.Header(), response.Body.String())
			}
		}},
		{name: "remove attachment", method: http.MethodDelete, path: "/api/v1/devices/" + device + "/attachments/" + detailsPartFixture, status: http.StatusNoContent, check: func(t *testing.T, stub *detailsServiceStub, _ *httptest.ResponseRecorder) {
			if stub.removedID != detailsPartFixture {
				t.Fatalf("removedID = %q", stub.removedID)
			}
		}},
		{name: "remove attachment rejects idempotency key", method: http.MethodDelete, path: "/api/v1/devices/" + device + "/attachments/" + detailsPartFixture, key: "no-key", status: http.StatusBadRequest},
		{name: "export without authority is 403", method: http.MethodGet, path: "/api/v1/device-details/export", err: devicemeta.ErrForbidden, status: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			stub := &detailsServiceStub{err: test.err}
			router := chi.NewRouter()
			if err := MountDeviceDetailsRoutes(router, DeviceDetailsRoutesConfig{Sessions: metadataSessionStub{}, Service: stub, ExpectedOrigin: "https://console.example.test", ResponseBytes: 4096, AttachmentBytes: 1024}); err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(test.method, test.path, strings.NewReader(test.body))
			request.Header.Set("Origin", "https://console.example.test")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			if test.method == http.MethodPost {
				request.Header.Set("Content-Type", "application/json")
			}
			if test.key != "" {
				request.Header.Set("Idempotency-Key", test.key)
			}
			metadataCookies(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q", response.Header().Get("Cache-Control"))
			}
			if test.check != nil {
				test.check(t, stub, response)
			}
		})
	}
}

func TestDeviceDetailsExportOpenAPIDescribesItsParts(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addDeviceDetailsOpenAPI(document)
	export := document["paths"].(map[string]any)["/api/v1/device-details/export"].(map[string]any)["get"].(map[string]any)
	parameters, _ := export["parameters"].([]map[string]any)
	if len(parameters) != 4 || parameters[1]["name"] != "Sec-Fetch-Site" || parameters[2]["name"] != "Sec-Fetch-Mode" || parameters[3]["name"] != "X-CSRF-Token" ||
		parameters[0]["name"] != "part" || parameters[0]["in"] != "query" || parameters[0]["required"] != false {
		t.Fatalf("export parameters = %v", parameters)
	}
	headers := export["responses"].(map[string]any)["200"].(map[string]any)["headers"].(map[string]any)
	if headers["X-BrewMDM-Device-Details-Next-Part"] == nil || headers["Cache-Control"] == nil {
		t.Fatalf("export headers = %v", headers)
	}
}

func TestDeviceAttachmentUploadRoutes(t *testing.T) {
	t.Parallel()
	const device = "ef1c79cc-1c42-484a-9dc0-a63e133a2e32"
	const maxAttachmentBytes = 16
	newUploadRequest := func(fieldName, fileName, mediaType string, payload []byte) *http.Request {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		header := make(textproto.MIMEHeader)
		header.Set("Content-Disposition", `form-data; name="`+fieldName+`"; filename="`+fileName+`"`)
		if mediaType != "" {
			header.Set("Content-Type", mediaType)
		}
		part, err := writer.CreatePart(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/devices/"+device+"/attachments", &body)
		req.Header.Set("Origin", "https://console.example.test")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		req.Header.Set("Content-Type", writer.FormDataContentType())
		metadataCookies(req)
		return req
	}

	stub := &detailsServiceStub{}
	router := chi.NewRouter()
	if err := MountDeviceDetailsRoutes(router, DeviceDetailsRoutesConfig{
		Sessions:        metadataSessionStub{},
		Service:         stub,
		ExpectedOrigin:  "https://console.example.test",
		ResponseBytes:   4096,
		AttachmentBytes: maxAttachmentBytes,
	}); err != nil {
		t.Fatal(err)
	}

	okResp := httptest.NewRecorder()
	router.ServeHTTP(okResp, newUploadRequest("file", "invoice.pdf", "application/pdf", []byte("small-pdf")))
	if okResp.Code != http.StatusCreated || stub.upload.FileName != "invoice.pdf" || stub.upload.MediaType != "application/pdf" || string(stub.upload.Content) != "small-pdf" {
		t.Fatalf("upload = %d %s (%+v)", okResp.Code, okResp.Body.String(), stub.upload)
	}

	tooBigResp := httptest.NewRecorder()
	router.ServeHTTP(tooBigResp, newUploadRequest("file", "big.bin", "application/octet-stream", bytes.Repeat([]byte("x"), maxAttachmentBytes+1)))
	if tooBigResp.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized upload status = %d, want 413: %s", tooBigResp.Code, tooBigResp.Body.String())
	}

	wrongPartResp := httptest.NewRecorder()
	router.ServeHTTP(wrongPartResp, newUploadRequest("wrong", "invoice.pdf", "application/pdf", []byte("ok")))
	if wrongPartResp.Code != http.StatusBadRequest {
		t.Fatalf("wrong part upload status = %d, want 400", wrongPartResp.Code)
	}
}
