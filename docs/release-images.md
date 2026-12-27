---
kind: reference
reader: operator
---

# Release images

Find the latest published control plane at `ghcr.io/m7kni/brewmdm-control-plane:main`.
Each publication has a `main-<sha7>` tag and one index for `linux/amd64` and `linux/arm64`.
Some commits have no image. A documentation change can skip publication and a later
push can replace a waiting build. If a tag is missing, use a published revision and
[pin its digest](guide/self-hosting/compose.md#choose-an-image).

For a release commit, the publisher verifies the index and tags that same digest with the
exact version, such as `v1.2.3`. It refuses to move an existing version tag to a different
digest. Self-hosting is for evaluation only.

## Package availability

Before publishing a `main` image, the build downloads and verifies the signed Homebrew feeds.
It puts the same [availability list](embedded-availability-index.md) in both platform images.
If the refresh fails, the build can use the committed snapshot. It must match its checksum,
be less than 30 days old and contain at least 5,000 formulae and 5,000 casks. The job summary
warns when this happens. Check the feed errors and run the scheduled refresh again when the
feeds recover. Publication stops only if neither list is usable. Tagging the resulting digest
for release keeps that list.

If you build the image offline with the other build dependencies already available, the
Dockerfile embeds the list in your checkout. It makes no request to Homebrew for this list.
Run `just availability-index-verify` to check the file and its digest. To use newer data,
run `just availability-index-refresh` on a connected builder and transfer the source tree
with both `registry.v1` and `registry.v1.sha256` before you build.

Check **Settings > System** for the age of the list. The server marks it stale after
30 days. After 90 days it answers `unknown` from that baseline until you install an image
with a newer list.

## What a release image must carry

A digest may be given a release tag only when all of these hold:

- the index holds exactly `linux/amd64` and `linux/arm64`;
- each platform image carries the `org.opencontainers.image.revision` label with the full commit SHA;
- each platform image has a SLSA build provenance attestation in the index;
- each platform image has an SPDX SBOM attestation in the index.

`just image-verify` checks all four for one digest and one commit. It only reads the registry, and it
needs no registry login:

```sh
just image-verify ghcr.io/m7kni/brewmdm-control-plane@sha256:<digest> <full commit SHA>
```

It prints the index digest, the digest of each platform image and the revision label as JSON, in the
shape a standalone release bundle takes as its image evidence. It exits 1 and lists what is wrong
otherwise. An image published without attestations fails the check. The check refuses a tag, because a
tag can move between the check and the release.

Adding a release tag to a verified index keeps its digest, so the attestations and labels that were
checked are the ones released. Never rebuild an image to release it.

## Reading the attestations

The attestations are stored in the image index, so the standard tool reads them without a login:

```sh
image=ghcr.io/m7kni/brewmdm-control-plane@sha256:<digest>
docker buildx imagetools inspect "$image" --format '{{json .Provenance}}'
docker buildx imagetools inspect "$image" --format '{{json .SBOM}}'
docker buildx imagetools inspect "$image" --format '{{json .Image}}'
```

The SBOM describes the files of the final image. It does not list the packages that were compiled into
the console bundle. The attestations are not signed: their integrity rests on the image digest, so
compare it with a digest from a source you trust. They are separate from the signed device and fleet
exports described in [SBOM attestation and export](sbom-attestation.md).

## Retention

The weekly registry cleanup deletes a `main-<sha7>` image 90 days after it was published. It never
deletes a digest that carries a version tag such as `v1.2.3` or `1.2.3`, `latest` or `main`. Such a
digest keeps its `main-<sha7>` tag, and its platform images and attestations stay with it because the
index names them. A release candidate tag such as `v1.2.3-rc.1` is not a release: the cleanup keeps the
ten newest.
