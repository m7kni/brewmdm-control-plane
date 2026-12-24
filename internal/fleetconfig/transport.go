package fleetconfig

import (
	"encoding/base64"
	"strings"
)

type TransportFile struct {
	Path          string `json:"path"`
	ContentBase64 string `json:"contentBase64"`
}
type ExportRequest struct {
	SourceRevision  string `json:"sourceRevision"`
	Scope           Scope  `json:"scope"`
	ReportOmissions bool   `json:"reportOmissions,omitempty"`
}
type ExportResponse struct {
	APIVersion   string          `json:"apiVersion"`
	BundleDigest string          `json:"bundleDigest"`
	Root         TransportFile   `json:"root"`
	Files        []TransportFile `json:"files"`
}

// OmittedMembers reads the report from the digest-covered group documents.
// The transport has no second copy that could disagree with the files.
func (response ExportResponse) OmittedMembers() (map[string][]MemberOmission, error) {
	report := map[string][]MemberOmission{}
	for _, file := range response.Files {
		if !strings.HasPrefix(file.Path, directories[staticGroup]) {
			continue
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(file.ContentBase64)
		if err != nil {
			return nil, invalid()
		}
		group, err := resourceFromBytes(raw)
		if err != nil {
			return nil, err
		}
		if spec, ok := serialSpec(group); ok && len(spec.OmittedMembers) > 0 {
			report[group.Key] = spec.OmittedMembers
		}
	}
	return report, nil
}

type PlanRequest struct {
	Root  TransportFile   `json:"root"`
	Files []TransportFile `json:"files"`
}

func DecodeExportRequest(raw []byte) (ExportRequest, error) {
	var request ExportRequest
	if !boundsAvailable() {
		return ExportRequest{}, failure("unavailable")
	}
	if uint64(len(raw)) > fleetBounds.RootBytes || decodeClosed(raw, []string{"sourceRevision", "scope"}, &request, "reportOmissions") != nil || !validSourceRevision(request.SourceRevision) {
		return ExportRequest{}, invalid()
	}
	var err error
	request.Scope, err = ValidateScope(request.Scope)
	return request, err
}
func DecodePlanRequest(raw []byte) (PlanRequest, error) {
	var request PlanRequest
	var err error
	request, err = decodePlanEnvelope(raw)
	if err != nil {
		return PlanRequest{}, invalid()
	}
	// Conversion checks canonical padded base64 and decoded metadata limits before
	// passing exact bytes to the production codec.
	if _, err := request.input(); err != nil {
		return PlanRequest{}, err
	}
	return request, nil
}
func (request PlanRequest) input() (Input, error) {
	if !boundsAvailable() {
		return Input{}, failure("unavailable")
	}
	if request.Root.Path != "fleet.json" || request.Files == nil || uint64(len(request.Files)) > fleetBounds.ResourceFiles {
		return Input{}, invalid()
	}
	decode := func(file TransportFile, maximum uint64) (File, error) {
		if len(file.ContentBase64) > base64.StdEncoding.EncodedLen(int(maximum)) { // #nosec G115 -- limits authorities reject values at or above MaxInt64.
			return File{}, invalid()
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(file.ContentBase64)
		if err != nil || uint64(len(raw)) > maximum || base64.StdEncoding.EncodeToString(raw) != file.ContentBase64 {
			return File{}, invalid()
		}
		return File{Path: file.Path, Content: raw}, nil
	}
	root, err := decode(request.Root, fleetBounds.RootBytes)
	if err != nil {
		return Input{}, err
	}
	input := Input{Root: root, Files: make([]File, 0, len(request.Files))}
	total := uint64(len(root.Content))
	if total > fleetBounds.BundleBytes {
		return Input{}, invalid()
	}
	for _, file := range request.Files {
		f, err := decode(file, fleetBounds.ResourceBytes)
		if err != nil {
			return Input{}, err
		}
		var ok bool
		total, ok = addWithin(total, uint64(len(f.Content)), fleetBounds.BundleBytes)
		if !ok {
			return Input{}, invalid()
		}
		input.Files = append(input.Files, f)
	}
	return input, nil
}

// transport returns the canonical bundle in the request shape plan and apply read.
func (bundle ValidatedBundle) transport() PlanRequest {
	request := PlanRequest{Root: transportFile(File{Path: "fleet.json", Content: bundle.Root}), Files: make([]TransportFile, 0, len(bundle.Files))}
	for _, file := range bundle.Files {
		request.Files = append(request.Files, transportFile(file))
	}
	return request
}
func transportFile(file File) TransportFile {
	return TransportFile{Path: file.Path, ContentBase64: base64.StdEncoding.EncodeToString(file.Content)}
}
