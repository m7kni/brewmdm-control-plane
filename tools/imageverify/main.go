// Command imageverify checks a published or rehearsed control-plane image against the release requirements.
//
//	imageverify -image REPOSITORY@sha256:DIGEST -revision FULL_COMMIT_SHA
//	imageverify -oci-layout /ABSOLUTE/PATH -digest sha256:DIGEST -revision FULL_COMMIT_SHA
//
// It reads a registry or local OCI layout through `docker buildx imagetools inspect`. The image
// must be one index holding exactly the released platforms, every platform image must carry the
// revision label of the commit, and every platform image must have a provenance and an SBOM
// attestation in the index. On success it prints the release evidence as JSON; on failure it prints
// every problem found and exits 1.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	indexMediaType          = "application/vnd.oci.image.index.v1+json"
	ociManifestMediaType    = "application/vnd.oci.image.manifest.v1+json"
	dockerManifestMediaType = "application/vnd.docker.distribution.manifest.v2+json"
	inTotoMediaType         = "application/vnd.in-toto+json"
	revisionLabel           = "org.opencontainers.image.revision"

	// BuildKit's attestation storage format: an attestation manifest sits in the same index as the
	// image it describes and names that image by digest.
	referenceType   = "vnd.docker.reference.type"
	referenceDigest = "vnd.docker.reference.digest"
	attestationType = "attestation-manifest"
	predicateType   = "in-toto.io/predicate-type"

	provenancePredicate = "https://slsa.dev/provenance/"
	sbomPredicate       = "https://spdx.dev/Document"

	inspectTimeout = 5 * time.Minute
)

// releasedPlatforms is what the image job of ci.yml builds.
var releasedPlatforms = []string{"linux/amd64", "linux/arm64"}

var (
	imagePattern    = regexp.MustCompile(`^([a-z0-9][a-z0-9.-]*(?::[0-9]+)?(?:/[a-z0-9][a-z0-9._-]*)+)@(sha256:[0-9a-f]{64})$`)
	digestPattern   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// evidence is the per-image shape that a standalone release bundle takes under image_manifests.
type evidence struct {
	IndexDigest string            `json:"index_digest"`
	Platforms   map[string]string `json:"platforms"`
	Labels      map[string]string `json:"labels"`
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Annotations map[string]string `json:"annotations"`
	Platform    struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
	} `json:"platform"`
}

type imageIndex struct {
	MediaType string       `json:"mediaType"`
	Manifests []descriptor `json:"manifests"`
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), inspectTimeout)
	err := run(ctx, os.Args[1:], os.Stdout)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "imageverify:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("imageverify", flag.ContinueOnError)
	image := flags.String("image", "", "published image, REPOSITORY@sha256:DIGEST")
	layout := flags.String("oci-layout", "", "absolute path to an unpublished OCI layout")
	layoutDigest := flags.String("digest", "", "BuildKit image index digest for -oci-layout")
	revision := flags.String("revision", "", "full commit SHA the image must be built from")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	var source, digest string
	if *layout != "" {
		if *image != "" || !digestPattern.MatchString(*layoutDigest) {
			return errors.New("-oci-layout requires -digest sha256:DIGEST and no -image")
		}
		if !filepath.IsAbs(*layout) || strings.ContainsAny(*layout, "@:%?#\r\n") {
			return errors.New("-oci-layout must be an absolute path without reference or URL delimiters")
		}
		source, digest = "oci-layout://"+*layout, *layoutDigest
	} else {
		if *layoutDigest != "" {
			return errors.New("-digest requires -oci-layout")
		}
		parts := imagePattern.FindStringSubmatch(*image)
		if parts == nil {
			return errors.New("-image must be REPOSITORY@sha256:DIGEST: a tag can move, so it is never verified")
		}
		source, digest = parts[1], parts[2]
	}
	if !revisionPattern.MatchString(*revision) {
		return errors.New("-revision must be a full 40 character lowercase commit SHA")
	}
	if *layout != "" {
		if err := verifyLayoutRoot(*layout, digest); err != nil {
			return err
		}
	}
	result, err := verify(ctx, source, digest, *revision)
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "%s\n", encoded)
	return err
}

// Buildx can inspect an unreferenced manifest blob by digest. Check that this is the
// index the OCI exporter actually placed at the root before inspecting that blob.
func verifyLayoutRoot(layout, digest string) error {
	raw, err := os.ReadFile(filepath.Join(layout, "index.json")) // #nosec G304 -- explicitly supplied local layout, fixed file name.
	if err != nil {
		return fmt.Errorf("read OCI layout index.json: %w", err)
	}
	var index imageIndex
	if err := json.Unmarshal(raw, &index); err != nil {
		return fmt.Errorf("decode OCI layout index.json: %w", err)
	}
	if len(index.Manifests) != 1 || index.Manifests[0].Digest != digest || index.Manifests[0].MediaType != indexMediaType {
		return fmt.Errorf("OCI layout root does not name a single image index at %s", digest)
	}
	return nil
}

func verify(ctx context.Context, repository, digest, revision string) (evidence, error) {
	ref := repository + "@" + digest
	var index imageIndex
	if err := readManifest(ctx, repository, digest, &index); err != nil {
		return evidence{}, err
	}
	if index.MediaType != indexMediaType {
		return evidence{}, fmt.Errorf("%s is %q, not an image index", ref, index.MediaType)
	}

	children := map[string]string{}
	childTypes := map[string]string{}
	attestations := map[string][]string{}
	var problems []error
	problem := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	for _, m := range index.Manifests {
		if kind, ok := m.Annotations[referenceType]; ok {
			if kind != attestationType {
				problem("%s has an unknown reference type %q", m.Digest, kind)
				continue
			}
			subject := m.Annotations[referenceDigest]
			attestations[subject] = append(attestations[subject], m.Digest)
			continue
		}
		platform := m.Platform.OS + "/" + m.Platform.Architecture
		if _, ok := children[platform]; ok {
			problem("the index names %s twice", platform)
			continue
		}
		children[platform] = m.Digest
		childTypes[platform] = m.MediaType
	}

	released := map[string]bool{}
	subjects := map[string]bool{}
	for _, platform := range releasedPlatforms {
		released[platform] = true
		if children[platform] == "" {
			problem("the index has no %s image", platform)
		}
		subjects[children[platform]] = true
	}
	for platform := range children {
		if !released[platform] {
			problem("the index has an unexpected %s image", platform)
		}
	}
	for subject := range attestations {
		if !subjects[subject] {
			problem("an attestation describes %q, which is not a released platform image", subject)
		}
	}
	if len(problems) != 0 {
		return evidence{}, errors.Join(problems...)
	}

	for _, platform := range releasedPlatforms {
		provenance, sbom, err := predicates(ctx, repository, attestations[children[platform]])
		if err != nil {
			return evidence{}, err
		}
		if !provenance {
			problem("%s has no provenance attestation", platform)
		}
		if !sbom {
			problem("%s has no SBOM attestation", platform)
		}
	}
	if len(problems) != 0 {
		return evidence{}, errors.Join(problems...)
	}

	// What a reader of the index sees for the attestations, one entry for each platform.
	var provenances map[string]struct{ SLSA map[string]any }
	var sboms map[string]struct {
		SPDX struct {
			Version  string            `json:"spdxVersion"`
			Packages []json.RawMessage `json:"packages"`
		}
	}
	for _, read := range []struct {
		format string
		into   any
	}{
		{"{{json .Provenance}}", &provenances},
		{"{{json .SBOM}}", &sboms},
	} {
		raw, err := inspect(ctx, "--format", read.format, ref)
		if err != nil {
			return evidence{}, err
		}
		if err := json.Unmarshal(raw, read.into); err != nil {
			return evidence{}, fmt.Errorf("decode %s of %s: %w", read.format, ref, err)
		}
	}
	for _, platform := range releasedPlatforms {
		if err := verifyChild(ctx, repository, children[platform], childTypes[platform], platform, revision); err != nil {
			problems = append(problems, err)
		}
		if len(provenances[platform].SLSA) == 0 {
			problem("%s provenance is not readable", platform)
		}
		if spdx := sboms[platform].SPDX; spdx.Version == "" || len(spdx.Packages) == 0 {
			problem("%s SBOM is not readable or lists no package", platform)
		}
	}
	if len(problems) != 0 {
		return evidence{}, errors.Join(problems...)
	}
	return evidence{IndexDigest: digest, Platforms: children, Labels: map[string]string{revisionLabel: revision}}, nil
}

// verifyChild checks the manifest named by the index and reads the config from that same child
// reference, rather than taking the label from an index-wide platform summary.
func verifyChild(ctx context.Context, repository, digest, mediaType, platform, revision string) error {
	if mediaType != ociManifestMediaType && mediaType != dockerManifestMediaType {
		return fmt.Errorf("%s child has media type %q, not an image manifest", platform, mediaType)
	}
	var manifest struct {
		MediaType string     `json:"mediaType"`
		Config    descriptor `json:"config"`
	}
	if err := readManifest(ctx, repository, digest, &manifest); err != nil {
		return fmt.Errorf("%s child: %w", platform, err)
	}
	if manifest.MediaType != mediaType || !digestPattern.MatchString(manifest.Config.Digest) {
		return fmt.Errorf("%s child is not a matching image manifest with a config digest", platform)
	}

	ref := repository + "@" + digest
	raw, err := inspect(ctx, "--format", "{{json .Image}}", ref)
	if err != nil {
		return err
	}
	var image struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Config       struct {
			Labels map[string]string `json:"Labels"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &image); err != nil {
		return fmt.Errorf("decode image config of %s: %w", ref, err)
	}
	var problems []error
	if got := image.OS + "/" + image.Architecture; got != platform {
		problems = append(problems, fmt.Errorf("the %s image is configured for %q", platform, got))
	}
	if got := image.Config.Labels[revisionLabel]; got != revision {
		problems = append(problems, fmt.Errorf("the %s image has revision label %q, want %s", platform, got, revision))
	}
	return errors.Join(problems...)
}

// predicates reports which of the two required attestations the manifests hold.
func predicates(ctx context.Context, repository string, digests []string) (provenance, sbom bool, err error) {
	for _, digest := range digests {
		var manifest struct {
			Layers []descriptor `json:"layers"`
		}
		if err := readManifest(ctx, repository, digest, &manifest); err != nil {
			return false, false, err
		}
		for _, layer := range manifest.Layers {
			if layer.MediaType != inTotoMediaType {
				continue
			}
			switch predicate := layer.Annotations[predicateType]; {
			case strings.HasPrefix(predicate, provenancePredicate):
				provenance = true
			case predicate == sbomPredicate:
				sbom = true
			}
		}
	}
	return provenance, sbom, nil
}

// readManifest fetches one manifest by digest and refuses bytes that do not have that digest.
func readManifest(ctx context.Context, repository, digest string, into any) error {
	if !digestPattern.MatchString(digest) {
		return fmt.Errorf("invalid manifest digest %q", digest)
	}
	ref := repository + "@" + digest
	raw, err := inspect(ctx, "--raw", ref)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if got := "sha256:" + hex.EncodeToString(sum[:]); got != digest {
		return fmt.Errorf("%s returned content with digest %s", ref, got)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("decode %s: %w", ref, err)
	}
	return nil
}

func inspect(ctx context.Context, args ...string) ([]byte, error) {
	// The image source and digests passed to inspect have been checked.
	cmd := exec.CommandContext(ctx, "docker", append([]string{"buildx", "imagetools", "inspect"}, args...)...) // #nosec G204 G702 -- a fixed program and checked arguments, without a shell.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("docker buildx imagetools inspect %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}
