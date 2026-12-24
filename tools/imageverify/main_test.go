package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	testRepository = "registry.example.test/team/control-plane"
	testRevision   = "0123456789abcdef0123456789abcdef01234567"
	otherRevision  = "fedcba9876543210fedcba9876543210fedcba98"
	provenanceV1   = provenancePredicate + "v1"
)

// dockerStub answers the one docker command the program may run, from files in STUB_REGISTRY.
const dockerStub = `#!/bin/sh
set -eu
[ "$1 $2 $3" = "buildx imagetools inspect" ] && [ "$#" -gt 4 ] || exit 99
last=
for arg do last=$arg; done
case "$last" in "$STUB_REPOSITORY"@sha256:*) ;; *) echo "unexpected reference $last" >&2; exit 98 ;; esac
case "$4" in
    --raw) cat "$STUB_REGISTRY/${last##*@sha256:}" ;;
    --format)
        case "$5" in
            '{{json .Image}}') cat "$STUB_REGISTRY/image-${last##*@sha256:}" ;;
            '{{json .Provenance}}') [ "${last##*@}" = "$STUB_INDEX" ] && cat "$STUB_REGISTRY/provenance" ;;
            '{{json .SBOM}}') [ "${last##*@}" = "$STUB_INDEX" ] && cat "$STUB_REGISTRY/sbom" ;;
            *) exit 96 ;;
        esac ;;
    *) exit 95 ;;
esac
`

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// registry is a synthetic published image. A test case changes it before publish writes it out.
type registry struct {
	dir       string
	mediaType string
	// predicates are the attestations of each platform; a platform without any gets no manifest.
	predicates map[string][]string
	// layerType is the media type of every attestation layer.
	layerType  string
	manifests  []map[string]any
	children   map[string]map[string]any
	image      map[string]any
	provenance map[string]any
	sbom       map[string]any
}

func imageConfig(platform, revision string) map[string]any {
	goos, arch, _ := strings.Cut(platform, "/")
	labels := map[string]string{"org.opencontainers.image.licenses": "AGPL-3.0-or-later"}
	if revision != "" {
		labels[revisionLabel] = revision
	}
	return map[string]any{"os": goos, "architecture": arch, "config": map[string]any{"Labels": labels}}
}

func platformManifest(platform string) map[string]any {
	goos, arch, _ := strings.Cut(platform, "/")
	return map[string]any{
		"mediaType": "application/vnd.oci.image.manifest.v1+json",
		"digest":    digestOf([]byte("image " + platform)),
		"platform":  map[string]string{"os": goos, "architecture": arch},
	}
}

func newRegistry(t *testing.T) *registry {
	t.Helper()
	r := &registry{
		dir:        t.TempDir(),
		mediaType:  indexMediaType,
		layerType:  inTotoMediaType,
		predicates: map[string][]string{},
		children:   map[string]map[string]any{},
		image:      map[string]any{},
		provenance: map[string]any{},
		sbom:       map[string]any{},
	}
	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		r.predicates[platform] = []string{sbomPredicate, provenanceV1}
		child := platformManifest(platform)
		r.children[platform] = child
		r.manifests = append(r.manifests, child)
		r.setImage(t, platform, imageConfig(platform, testRevision))
		r.provenance[platform] = map[string]any{"SLSA": map[string]any{"buildDefinition": map[string]any{"buildType": "test"}}}
		r.sbom[platform] = map[string]any{"SPDX": map[string]any{
			"spdxVersion": "SPDX-2.3",
			"packages":    []map[string]string{{"name": "example"}},
		}}
	}
	return r
}

func (r *registry) put(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func (r *registry) putJSON(t *testing.T, name string, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if name == "" {
		name = strings.TrimPrefix(digestOf(data), "sha256:")
	}
	r.put(t, name, data)
	return data
}

func (r *registry) childDigest(platform string) string {
	return r.children[platform]["digest"].(string)
}

func (r *registry) setImage(t *testing.T, platform string, config map[string]any) {
	t.Helper()
	configDigest := digestOf(r.putJSON(t, "", config))
	child := r.children[platform]
	digest := digestOf(r.putJSON(t, "", map[string]any{
		"schemaVersion": 2,
		"mediaType":     child["mediaType"],
		"config":        map[string]string{"digest": configDigest},
		"layers":        []any{},
	}))
	child["digest"] = digest
	r.putJSON(t, "image-"+strings.TrimPrefix(digest, "sha256:"), config)
	r.image[platform] = config
}

// attest writes one attestation manifest and adds it to the index for the named subject.
func (r *registry) attest(t *testing.T, subject string, predicates []string) string {
	t.Helper()
	var layers []map[string]any
	for _, predicate := range predicates {
		layers = append(layers, map[string]any{
			"mediaType":   r.layerType,
			"digest":      digestOf([]byte(subject + predicate)),
			"annotations": map[string]string{predicateType: predicate},
		})
	}
	digest := digestOf(r.putJSON(t, "", map[string]any{"schemaVersion": 2, "layers": layers, "subject": subject}))
	r.manifests = append(r.manifests, map[string]any{
		"mediaType":   "application/vnd.oci.image.manifest.v1+json",
		"digest":      digest,
		"annotations": map[string]string{referenceType: attestationType, referenceDigest: subject},
		"platform":    map[string]string{"os": "unknown", "architecture": "unknown"},
	})
	return digest
}

// publish writes the registry, puts the docker stub on PATH and returns the index digest.
func (r *registry) publish(t *testing.T) string {
	t.Helper()
	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		if len(r.predicates[platform]) != 0 {
			r.attest(t, r.childDigest(platform), r.predicates[platform])
		}
	}
	r.putJSON(t, "provenance", r.provenance)
	r.putJSON(t, "sbom", r.sbom)
	index := digestOf(r.putJSON(t, "", map[string]any{
		"schemaVersion": 2, "mediaType": r.mediaType, "manifests": r.manifests,
	}))

	r.putJSON(t, "image-"+strings.TrimPrefix(index, "sha256:"), r.image)

	bin := t.TempDir()
	stub := filepath.Join(bin, "docker")
	if err := os.WriteFile(stub, []byte(dockerStub), 0o700); err != nil { // #nosec G306 -- an executable stub in a test temp dir.
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("STUB_REGISTRY", r.dir)
	t.Setenv("STUB_REPOSITORY", testRepository)
	t.Setenv("STUB_INDEX", index)
	return index
}

func TestAcceptsAReleasableImageAndPrintsItsEvidence(t *testing.T) {
	for name, predicate := range map[string]string{"SLSA v1": provenanceV1, "SLSA v0.2": provenancePredicate + "v0.2"} {
		t.Run(name, func(t *testing.T) {
			r := newRegistry(t)
			r.predicates["linux/arm64"] = []string{predicate, sbomPredicate}
			index := r.publish(t)
			var out bytes.Buffer
			if err := run(t.Context(), []string{"-image", testRepository + "@" + index, "-revision", testRevision}, &out); err != nil {
				t.Fatal(err)
			}
			// Decoded loosely, so a field added to the evidence fails: the bundle that takes it
			// refuses any key it does not know.
			var got map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("output is not JSON: %v\n%s", err, out.String())
			}
			want := map[string]any{
				"index_digest": index,
				"platforms":    map[string]any{"linux/amd64": r.childDigest("linux/amd64"), "linux/arm64": r.childDigest("linux/arm64")},
				"labels":       map[string]any{revisionLabel: testRevision},
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("evidence = %v, want %v", got, want)
			}
		})
	}
}

func TestVerifiesOnlyTheExportedOCIIndex(t *testing.T) {
	r := newRegistry(t)
	index := r.publish(t)
	layout := t.TempDir()
	t.Setenv("STUB_REPOSITORY", "oci-layout://"+layout)
	args := []string{"-oci-layout", layout, "-digest", index, "-revision", testRevision}
	writeRoot := func(digest string) {
		t.Helper()
		raw, err := json.Marshal(imageIndex{Manifests: []descriptor{{Digest: digest, MediaType: indexMediaType}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(layout, "index.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The requested blob is readable, but it is not the image the exporter named at the root.
	writeRoot(digestOf([]byte("another index")))
	refuse(t, args, "OCI layout root does not name a single image index at "+index)

	writeRoot(index)
	var out bytes.Buffer
	if err := run(t.Context(), args, &out); err != nil {
		t.Fatal(err)
	}
	var got evidence
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.IndexDigest != index || got.Platforms["linux/amd64"] != r.childDigest("linux/amd64") ||
		got.Platforms["linux/arm64"] != r.childDigest("linux/arm64") || got.Labels[revisionLabel] != testRevision {
		t.Fatalf("unexpected evidence: %+v", got)
	}
}

func TestRefusesAnImageThatIsNotReleasable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, r *registry)
		want   string
	}{
		{"built without attestations", func(_ *testing.T, r *registry) {
			clear(r.predicates)
			clear(r.provenance)
			clear(r.sbom)
		}, "linux/amd64 has no provenance attestation"},
		{"one platform without an SBOM", func(_ *testing.T, r *registry) {
			r.predicates["linux/arm64"] = []string{provenanceV1}
		}, "linux/arm64 has no SBOM attestation"},
		{"one platform without provenance", func(_ *testing.T, r *registry) {
			r.predicates["linux/arm64"] = []string{sbomPredicate}
		}, "linux/arm64 has no provenance attestation"},
		{"attestation layers that are not in-toto", func(_ *testing.T, r *registry) {
			r.layerType = "application/octet-stream"
		}, "linux/amd64 has no provenance attestation"},
		{"an attestation of some other image", func(t *testing.T, r *registry) {
			r.attest(t, digestOf([]byte("some other image")), []string{provenanceV1, sbomPredicate})
		}, "which is not a released platform image"},
		{"unknown reference type", func(_ *testing.T, r *registry) {
			m := platformManifest("linux/amd64")
			m["annotations"] = map[string]string{referenceType: "something-else"}
			r.manifests = append(r.manifests, m)
		}, "unknown reference type"},
		{"attestation content changed", func(t *testing.T, r *registry) {
			digest := r.attest(t, r.childDigest("linux/amd64"), []string{provenanceV1})
			r.put(t, strings.TrimPrefix(digest, "sha256:"), []byte("{}"))
		}, "returned content with digest"},
		{"provenance not readable", func(_ *testing.T, r *registry) {
			delete(r.provenance, "linux/arm64")
		}, "linux/arm64 provenance is not readable"},
		{"SBOM lists nothing", func(_ *testing.T, r *registry) {
			r.sbom["linux/arm64"] = map[string]any{"SPDX": map[string]any{"spdxVersion": "SPDX-2.3"}}
		}, "linux/arm64 SBOM is not readable or lists no package"},
		{"one platform without the revision label", func(t *testing.T, r *registry) {
			r.setImage(t, "linux/arm64", imageConfig("linux/arm64", ""))
		}, `the linux/arm64 image has revision label ""`},
		{"one platform built from another commit", func(t *testing.T, r *registry) {
			r.setImage(t, "linux/amd64", imageConfig("linux/amd64", otherRevision))
		}, "the linux/amd64 image has revision label \"" + otherRevision + "\""},
		{"a short revision label", func(t *testing.T, r *registry) {
			r.setImage(t, "linux/amd64", imageConfig("linux/amd64", testRevision[:7]))
		}, "the linux/amd64 image has revision label"},
		{"image configured for another architecture", func(t *testing.T, r *registry) {
			r.setImage(t, "linux/arm64", imageConfig("linux/amd64", testRevision))
		}, `the linux/arm64 image is configured for "linux/amd64"`},
		{"a platform is missing", func(_ *testing.T, r *registry) {
			r.manifests = r.manifests[:1]
			delete(r.predicates, "linux/arm64")
		}, "the index has no linux/arm64 image"},
		{"a platform that is not released", func(_ *testing.T, r *registry) {
			r.manifests = append(r.manifests, platformManifest("linux/386"))
		}, "unexpected linux/386 image"},
		{"a platform named twice", func(_ *testing.T, r *registry) {
			again := platformManifest("linux/amd64")
			again["digest"] = digestOf([]byte("another amd64 image"))
			r.manifests = append(r.manifests, again)
		}, "names linux/amd64 twice"},
		{"not an index", func(_ *testing.T, r *registry) {
			r.mediaType = "application/vnd.oci.image.manifest.v1+json"
		}, "not an image index"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRegistry(t)
			tc.change(t, r)
			refuse(t, []string{"-image", testRepository + "@" + r.publish(t), "-revision", testRevision}, tc.want)
		})
	}
}

// The index must be the one named: a registry that answers with other bytes is refused.
func TestRefusesAnIndexWithAnotherDigest(t *testing.T) {
	r := newRegistry(t)
	index := r.publish(t)
	r.put(t, strings.TrimPrefix(index, "sha256:"), []byte("{}"))
	refuse(t, []string{"-image", testRepository + "@" + index, "-revision", testRevision}, "returned content with digest")
}

func TestRefusesAnImageWithAChangedPlatformChild(t *testing.T) {
	r := newRegistry(t)
	index := r.publish(t)
	child := r.childDigest("linux/arm64")
	r.put(t, strings.TrimPrefix(child, "sha256:"), []byte("{}"))
	refuse(t, []string{"-image", testRepository + "@" + index, "-revision", testRevision},
		"linux/arm64 child: "+testRepository+"@"+child+" returned content with digest")
}

func TestRefusesARevisionMismatchOnTheNamedChild(t *testing.T) {
	r := newRegistry(t)
	r.setImage(t, "linux/arm64", imageConfig("linux/arm64", otherRevision))
	// The index-level summary still reports the requested label. The child named by the index
	// is the source of truth for its own label.
	r.image["linux/arm64"] = imageConfig("linux/arm64", testRevision)
	index := r.publish(t)
	refuse(t, []string{"-image", testRepository + "@" + index, "-revision", testRevision},
		"the linux/arm64 image has revision label \""+otherRevision+"\"")
}

func TestReportsAnImageTheRegistryDoesNotHave(t *testing.T) {
	newRegistry(t).publish(t)
	missing := testRepository + "@" + digestOf([]byte("missing"))
	refuse(t, []string{"-image", missing, "-revision", testRevision}, "docker buildx imagetools inspect --raw "+missing)
}

func TestRefusesArgumentsThatDoNotNameOneImmutableImage(t *testing.T) {
	index := newRegistry(t).publish(t)
	good := testRepository + "@" + index
	const badImage, badRevision = "-image must be", "-revision must be"
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no image", []string{"-revision", testRevision}, badImage},
		{"a tag", []string{"-image", testRepository + ":v1.0.0", "-revision", testRevision}, badImage},
		{"a tag and digest", []string{"-image", testRepository + ":v1.0.0@" + index, "-revision", testRevision}, badImage},
		{"an option", []string{"-image", "--builder/x@" + index, "-revision", testRevision}, badImage},
		{"no revision", []string{"-image", good}, badRevision},
		{"a short revision", []string{"-image", good, "-revision", testRevision[:7]}, badRevision},
		{"an extra word", []string{"-image", good, "-revision", testRevision, "extra"}, "unexpected argument"},
	} {
		t.Run(tc.name, func(t *testing.T) { refuse(t, tc.args, tc.want) })
	}
}

func refuse(t *testing.T, args []string, want string) {
	t.Helper()
	var out bytes.Buffer
	err := run(t.Context(), args, &out)
	if err == nil {
		t.Fatalf("accepted: %s", out.String())
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not mention %q", err, want)
	}
	if out.Len() != 0 {
		t.Errorf("printed evidence for a refused image: %s", out.String())
	}
}
