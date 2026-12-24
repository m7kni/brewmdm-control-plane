#!/bin/sh
set -eu

destination=${1:?usage: provision-linux-tools.sh DESTINATION [arm64|amd64]}
architecture=${2:-$(uname -m)}

case "$architecture" in
  arm64|aarch64)
    temurin_archive=OpenJDK21U-jdk_aarch64_linux_hotspot_21.0.8_9.tar.gz
    temurin_sha256=e5c41a1ab0865ea5de9b4529bf8526005f1d4593090845387d14fe450ce39c33
    ;;
  amd64|x86_64)
    temurin_archive=OpenJDK21U-jdk_x64_linux_hotspot_21.0.8_9.tar.gz
    temurin_sha256=f2dc5418092c43003db8f9005c4a286e1c0104fea96ccdd49e8ebd037cac9219
    ;;
  *)
    printf 'unsupported validator architecture: %s\n' "$architecture" >&2
    exit 1
    ;;
esac

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT HUP INT TERM

# download OUTPUT URL... tries each source in turn, five times, with a longer pause
# after each round, so that one host that is down for a minute does not fail the job.
download() {
  output=$1
  shift
  for pause in 5 10 20 40 0; do
    for url in "$@"; do
      # Bounded: a stalled transfer (below 10 KiB/s for 60 s) or a whole download
      # past 10 minutes fails and is retried, rather than hanging the CI job to its
      # timeout. Each artefact is still checked against its pinned digest below,
      # whichever source it came from.
      if curl --fail --location --proto '=https' --tlsv1.2 --silent --show-error \
        --connect-timeout 30 --speed-limit 10240 --speed-time 60 --max-time 600 \
        --output "$output" "$url"; then
        return 0
      fi
      printf 'download failed: %s\n' "$url" >&2
    done
    sleep "$pause"
  done
  return 1
}

download "$scratch/temurin.tar.gz" \
  "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.8%2B9/$temurin_archive"
printf '%s  %s\n' "$temurin_sha256" "$scratch/temurin.tar.gz" | sha256sum --check --status

# The project publishes the same archive to Maven Central, which is there more often.
download "$scratch/jena.tar.gz" \
  https://repo1.maven.org/maven2/org/apache/jena/apache-jena/6.1.0/apache-jena-6.1.0.tar.gz \
  https://archive.apache.org/dist/jena/binaries/apache-jena-6.1.0.tar.gz
printf '%s  %s\n' \
  6aa4bb8eeb41c0d05c30f3c91a7eb065bd867af00a6a95fd10f7873b90271c62734b28aebd7ae648d5be6b1e185c9037df90633c471a68b791b19026fd03ea3a \
  "$scratch/jena.tar.gz" | sha512sum --check --status

download "$scratch/tools-java.zip" \
  https://github.com/spdx/tools-java/releases/download/v2.0.4/tools-java-2.0.4.zip
printf '%s  %s\n' \
  0402775f1cad1f81ac6456b39de4e8b1011003b585a2f61ea526b46ba3999ef0 \
  "$scratch/tools-java.zip" | sha256sum --check --status

install -d -m 0755 "$destination/jdk" "$destination/jena" \
  "$destination/tools-java"
tar -xzf "$scratch/temurin.tar.gz" --strip-components=1 -C "$destination/jdk"
tar -xzf "$scratch/jena.tar.gz" --strip-components=1 -C "$destination/jena"
unzip -q "$scratch/tools-java.zip" -d "$destination/tools-java"

test -x "$destination/jdk/bin/java"
test -x "$destination/jena/bin/shacl"
test -x "$destination/jena/bin/riot"
test -f "$destination/tools-java/tools-java-2.0.4-jar-with-dependencies.jar"
