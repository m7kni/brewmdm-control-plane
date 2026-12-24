# Advisory candidate catalogues

Dated, inert candidate catalogues from `cmd/advisory-catalogue`. Nothing here is
embedded or loaded at runtime: the shipped catalogue is
`internal/advisory/catalogue.json`, and no row below is approved. A candidate row
is evidence for a reviewer, not a mapping.

Each file is gzip of the generator's output. The raw inputs are not committed.

## Disputed package identity review, 20 December 2026

This record revisits the 13 historical links and the seven additional formulae
from the 15 December spot check. The historical set is exactly the 13 `stale`
rows in `candidate-2026-12-12` (committed in `a6a05ae64`); the seven additional
rows are in that same snapshot and none is approved. The five later approvals
(`53a2e899a`) are outside the sample. The [reviewed catalogue](../catalogue.json)
at `f22d52501` is `2026-12-20.1` with 18 approvals, all retained without byte
changes. The review confirms 14 package identities, rejects three proposed
inferences for unlinked formulae, and leaves three provider identities unresolved.
It contradicts none of the approved links and makes no new approval.

An approved link identifies the package for every version of that formula
(`6fbf3d3e3`). It does not assert that every release is affected. The advisory's
own ranges decide applicability. The versions below identify what the sources
say, not what a device runs. Git boundaries in the table are abbreviated;
`fixed` is exclusive, and an omitted fix is not an inferred release boundary.
Production formula routing supports OSV for OSS-Fuzz and NVD for CPE, not
arbitrary PyPI, npm, or Go coordinates.

### Historical links (13 approved)

Formula and OSS-Fuzz project links are pinned to Homebrew `321fdedd5` and
OSS-Fuzz `072ab5ee6`. Public advisory records were read on 20 December 2026.
The five `OSV-FIXTURE-*` entries in historical catalogue evidence are not
public advisories; the rows below cite independent public evidence instead.

| Formula | Recorded OSS-Fuzz package | Disposition and upstream evidence | Advisory and version evidence |
|---|---|---|---|
| [assimp][brew-assimp] | [assimp][fuzz-assimp] | Confirmed. The `v6.0.6` source archive builds the upstream [Open Asset Import Library][src-assimp], not a consumer of it. | [OSV-2021-1641](https://osv.dev/vulnerability/OSV-2021-1641) names `OSS-Fuzz:assimp`, Git `8a975549` to fixed `94c0e9d8`; includes `5.2.0` and `v5.2.0`. |
| [curl][brew-curl] | [curl][fuzz-curl] | Confirmed. The `8.24.0` tarball is from the [curl project's download site][src-curl]. The old OSS-Fuzz homepage names the same project; the archive and canonical Git source agree. | [OSV-2018-209](https://osv.dev/vulnerability/OSV-2018-209) names `OSS-Fuzz:curl`, Git introduced `7ee59512`, fixed events `cb5accab` and `2c0c4dff`; lists `curl-7_57_0`, not the formula's dotted release notation. |
| [draco][brew-draco] | [draco][fuzz-draco] | Confirmed. The formula builds the `1.5.9` [Draco mesh and point-cloud codec][src-draco] from the project's tagged source. | [OSV-2020-2200](https://osv.dev/vulnerability/OSV-2020-2200) names `OSS-Fuzz:draco`, Git `25484b31` to fixed `c2d57bc9`; lists `1.4.0` and `1.4.1`. |
| [harfbuzz][brew-harfbuzz] | [harfbuzz][fuzz-harfbuzz] | Confirmed. The named `15.2.0` archive is the [HarfBuzz text shaping library][src-harfbuzz]. | [OSV-2018-115](https://osv.dev/vulnerability/OSV-2018-115) names `OSS-Fuzz:harfbuzz`, Git `7b21319e` to fixed `72d8f763`; lists `2.1.2`, `2.1.3` and `2.2.0`. |
| [htslib][brew-htslib] | [htslib][fuzz-htslib] | Confirmed. The `htslib-1.25` release archive is the [C library for sequencing data][src-htslib], not a sequencing tool built on it. | [OSV-2020-1222](https://osv.dev/vulnerability/OSV-2020-1222) names `OSS-Fuzz:htslib`, Git `dd6f0b72` to fixed `39acb958`; lists `1.10`, `1.10.1` and `1.10.2`. |
| [jpeg-turbo][brew-jpeg] | [libjpeg-turbo][fuzz-jpeg] | Confirmed. Despite the shorter formula name, the `libjpeg-turbo-3.2.2` archive builds the [libjpeg-turbo codec][src-jpeg]. | [OSV-2026-1068](https://osv.dev/vulnerability/OSV-2026-1068) names `OSS-Fuzz:libjpeg-turbo`, Git `489dac05` to fixed `76b7feab`; the explicit list includes `3.1.4` and `3.2.0`. |
| [libass][brew-libass] | [libass][fuzz-libass] | Confirmed. The `libass-0.17.5` archive builds the upstream [ASS/SSA subtitle renderer][src-libass]. | [OSV-2020-2099](https://osv.dev/vulnerability/OSV-2020-2099) names `OSS-Fuzz:libass`, Git `910211f1` to fixed `01713747`; lists `0.15.0`. |
| [libxml2][brew-libxml2] | [libxml2][fuzz-libxml2] | Confirmed. The `2.15.4` GNOME release archive is the [libxml2 C library][src-libxml2]; that source record identifies the GNOME project as canonical. The catalogue's GitHub repository is the read-only mirror. | [OSV-2026-565](https://osv.dev/vulnerability/OSV-2026-565) names `OSS-Fuzz:libxml2` on GNOME GitLab, Git `07b13346` to fixed `a7511af0`, then introduced `d1bccc48` with no later fix in that record; lists `v2.15.3`. |
| [libyaml][brew-libyaml] | [libyaml][fuzz-libyaml] | Confirmed. The `0.2.7` archive builds the upstream [C parser and emitter][src-libyaml], not a language binding. | [OSV-2020-1611](https://osv.dev/vulnerability/OSV-2020-1611) names `OSS-Fuzz:libyaml`, Git introduced `acd6f6f0` with no fixed event; lists `0.2.6-rc.1`, `0.2.6` and `0.2.7`. |
| [miniz][brew-miniz] | [miniz][fuzz-miniz] | Confirmed. The `3.1.2` archive builds [Miniz][src-miniz], its own Deflate library, not zlib itself. | [OSV-2020-2151](https://osv.dev/vulnerability/OSV-2020-2151) names `OSS-Fuzz:miniz`, Git `1e7621d9` to fixed `b43f8a0c`; lists `2.2.0`. |
| [openssl@3][brew-openssl] | [openssl][fuzz-openssl] | Confirmed. The `openssl-3.5.10` tarball is the 3.x source line of the [OpenSSL toolkit][src-openssl], not a different package. No sibling formula inherits the link. | [OSV-2018-153](https://osv.dev/vulnerability/OSV-2018-153) names `OSS-Fuzz:openssl`, Git `902f7d5c` to fixed `0df65d82`; lists `OpenSSL_1_1_1-pre1` through `OpenSSL_1_1_1-pre7`. Those versions do not qualify the 3.x line for this record. |
| [sqlite][brew-sqlite] | `sqlite` (nearest project: [sqlite3][fuzz-sqlite3]) | Unresolved; retain the existing link. The `sqlite-autoconf-3550000` archive is the SQLite engine and CLI. OSS-Fuzz's `sqlite3` [build source][src-fuzz-sqlite3] comes from sqlite.org and its `main_repo` is the [official SQLite mirror][src-sqlite]. The pinned project directory and the public OSS-Fuzz export do not establish that `OSS-Fuzz:sqlite` and `OSS-Fuzz:sqlite3` are equivalent; the Go and JDBC projects are separate. | [SQLite's CVE-2025-6965 record](https://www.sqlite.org/cves.html#CVE-2025-6965) names the `3.50.2` fix. That confirms the upstream release line, not an OSS-Fuzz package alias. No non-withdrawn record under either name was found in the OSS-Fuzz export read on the review date. |
| [xz][brew-xz] | [xz][fuzz-xz] | Confirmed. The `xz-5.8.5` tarball and the pinned project record identify [XZ Utils][src-xz], including `liblzma`, not another implementation of the file format. | [Upstream CVE-2025-31115 advisory](https://tukaani.org/xz/threaded-decoder-early-free.html) gives `5.3.3alpha` through `5.8.0`, fixed in `5.8.1`. This is XZ Utils release evidence, not an OSS-Fuzz query result. |

### Additional spot-check rows (7 unlinked)

Formula links use the captured Homebrew head `9d83c5b08`. Snapshot statuses are
preserved below. A package can be identified without having a supported
provider coordinate. Rejected refers to the particular inference, not to the
formula or its eligibility for a future review.

| Formula | Snapshot status | Disposition and upstream evidence | Advisory and version evidence |
|---|---|---|---|
| [a2ps][brew-a2ps] | no-candidate | Unresolved provider identity. The GNU `a2ps-4.15.8` release is the [GNU Any-to-PostScript filter](https://www.gnu.org/software/a2ps/). The snapshot has no OSV coordinate; it does not show there are no advisories. | [Debian's CVE-2014-0466 record](https://security-tracker.debian.org/tracker/CVE-2014-0466) names `a2ps` `4.14` and gives distribution-specific fixed versions, such as `1:4.14-8` for unstable. Neither the Debian coordinate nor its revision is a BrewMDM formula mapping. |
| [actions-languageserver][brew-actions] | no-candidate | Reject the whole-repository inference. The formula installs `languageserver/bin` and `languageserver/dist`. The [release manifest][src-actions] names the independently published npm package `@actions/languageserver`, not the whole language-services source tree. | The manifest gives `0.3.62`. No package-scoped advisory or affected boundary is retained in the snapshot. The public GitHub advisory lookup for that npm name returned no entries on the review date, not proof of absence. |
| [apache-arrow][brew-arrow] | ambiguous | Confirmed as Arrow C++ only. The formula builds `cpp` from the `26.0.1` archive. The [Arrow C++ source record][src-arrow] and the [OSS-Fuzz Arrow build][fuzz-arrow] both name that component. This resolves the product behind `OSS-Fuzz:arrow` in the reviewed evidence; the row stays unlinked. | [OSV-2025-852](https://osv.dev/vulnerability/OSV-2025-852) names `OSS-Fuzz:arrow`, Git introduced `64f2055f`, fixed events `f83b301c` and `52704cbb`; lists `apache-arrow-22.0.0` and two release candidates. The separate [GHSA-5wvp-7f3h-6wmm](https://osv.dev/vulnerability/GHSA-5wvp-7f3h-6wmm) names PyPI `pyarrow`, `0.14.0` to before `14.0.1`; that range does not transfer to the C++ formula. |
| [apache-arrow-glib][brew-arrow-glib] | ambiguous | Reject inheritance of project-level Arrow evidence. The formula builds the [Meson `arrow-glib` project][src-arrow-glib] from `c_glib` and depends on the separate C++ formula. Sharing the `26.0.1` archive does not make the bindings the C++ package. | [OSV-2025-852](https://osv.dev/vulnerability/OSV-2025-852) lists `apache-arrow-22.0.0` under `OSS-Fuzz:arrow`, whose checked build is C++. [GHSA-cjw4-2w9r-r8mv](https://osv.dev/vulnerability/GHSA-cjw4-2w9r-r8mv) gives `0.12.0` to before `0.15.1` for PyPI `pyarrow` and RubyGems `red-arrow`, not `arrow-glib`. No GLib package boundary is established by those records. |
| [azure-core-cpp][brew-azure] | no-candidate | Reject the whole-repository inference. The formula builds `sdk/core/azure-core` from `azure-core_1.16.5`. The [component manifest][src-azure] names `azure-core-cpp`; it is not the entire SDK or any of its language siblings. | [Component release notes][src-azure-release] record fixes in `1.16.5`. The snapshot gives no advisory coordinate or package-scoped affected interval; a fix in the release notes is not a lower affected bound. |
| [black][brew-black] | ambiguous | Confirmed as PyPI `black`, but no formula route. The [upstream manifest][src-black] names `black`, and the [PyPI release metadata][pypi-black] publishes the exact `black-26.12.0` source archive in the formula. | [PYSEC-2024-48](https://osv.dev/vulnerability/PYSEC-2024-48) names `PyPI:black`; the ecosystem range is introduced `0`, fixed `24.3.0`. That is evidence for this package and advisory, not reason to approve an unsupported route. |
| [mmctl][brew-mmctl] | ambiguous | Unresolved provider identity. The formula builds `server/cmd/mmctl` at `v12.1.1`. The [command's readme][src-mmctl] identifies a remote CLI and the [Go module manifest][src-mmctl-module] identifies its containing module. Neither qualifies the server's advisories for the CLI. | [GHSA-247x-7qw8-fp98](https://osv.dev/vulnerability/GHSA-247x-7qw8-fp98) names the server coordinate, including `11.4.0-rc1` to before `11.4.1`. [GHSA-m2w9-h2mm-79qr](https://github.com/advisories/GHSA-m2w9-h2mm-79qr) also names the containing `server/v8` module and uses Go pseudo-versions, not the formula's release tag. Neither establishes a CLI-specific affected boundary or a supported CLI coordinate. |

[brew-assimp]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/a/assimp.rb
[brew-curl]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/c/curl.rb
[brew-draco]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/d/draco.rb
[brew-harfbuzz]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/h/harfbuzz.rb
[brew-htslib]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/h/htslib.rb
[brew-jpeg]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/j/jpeg-turbo.rb
[brew-libass]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/lib/libass.rb
[brew-libxml2]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/lib/libxml2.rb
[brew-libyaml]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/lib/libyaml.rb
[brew-miniz]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/m/miniz.rb
[brew-openssl]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/o/openssl%403.rb
[brew-sqlite]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/s/sqlite.rb
[brew-xz]: https://github.com/Homebrew/homebrew-core/blob/321fdedd502a9d69f041e5d69687ffe253fb5e22/Formula/x/xz.rb
[fuzz-assimp]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/assimp/project.yaml
[fuzz-curl]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/curl/project.yaml
[fuzz-draco]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/draco/project.yaml
[fuzz-harfbuzz]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/harfbuzz/project.yaml
[fuzz-htslib]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/htslib/project.yaml
[fuzz-jpeg]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/libjpeg-turbo/project.yaml
[fuzz-libass]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/libass/project.yaml
[fuzz-libxml2]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/libxml2/project.yaml
[fuzz-libyaml]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/libyaml/project.yaml
[fuzz-miniz]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/miniz/project.yaml
[fuzz-openssl]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/openssl/project.yaml
[fuzz-sqlite3]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/sqlite3/project.yaml
[fuzz-xz]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/xz/project.yaml
[src-assimp]: https://github.com/assimp/assimp/blob/8b4672d548aeef3120a5e38825f6a8b0e161199b/Readme.md#L1-L4
[src-curl]: https://github.com/curl/curl/blob/ee4a5fa3c07f662437271358b54991e38f31555f/README.md#L7-L12
[src-draco]: https://github.com/google/draco/blob/d6c1acf366a9c8745e6f1e96d94c2ddcad279e21/README.md#L220-L224
[src-harfbuzz]: https://github.com/harfbuzz/harfbuzz/blob/78f3e5c9e1bed4561b7d229b5fb79b422df6107c/README.md#L17-L19
[src-htslib]: https://github.com/samtools/htslib/blob/0ce6f9fce842e6108b759b88b48efdf25ca43af4/README.md#L6-L9
[src-jpeg]: https://github.com/libjpeg-turbo/libjpeg-turbo/blob/a09e1684e478f24a7d37b2413e4e4367b0157541/README.md#L4-L7
[src-libass]: https://github.com/libass/libass/blob/580dbad688b9593d233a08e07d404f1a27957805/README.md#L3
[src-libxml2]: https://github.com/GNOME/libxml2/blob/3acad2a5e40c0aad4ba66d5233424e0916d74460/README.md#L1-L10
[src-libyaml]: https://github.com/yaml/libyaml/blob/1ebd83d894d4fc476a23977e85a2164c28aadf6b/ReadMe.md#L1
[src-miniz]: https://github.com/richgel999/miniz/blob/347653fb1b4dec254f71cebe3b6ca40fdaeab458/readme.md#L1-L3
[src-openssl]: https://github.com/openssl/openssl/blob/9f08dad1be856454f2f0efa69ea1defeea26d00f/README.md#L1-L14
[src-sqlite]: https://github.com/sqlite/sqlite/blob/b95bb0a82c5012f260946b043b1b1394f574ae34/README.md#L1-L9
[src-fuzz-sqlite3]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/sqlite3/Dockerfile
[src-xz]: https://github.com/tukaani-project/xz/blob/59fe283691c0d18793e3aad43cdf45ea700a3972/README#L2
[brew-a2ps]: https://github.com/Homebrew/homebrew-core/blob/9d83c5b08f3c579d34591dfadbcb91a44d7b890a/Formula/a/a2ps.rb
[brew-actions]: https://github.com/Homebrew/homebrew-core/blob/9d83c5b08f3c579d34591dfadbcb91a44d7b890a/Formula/a/actions-languageserver.rb
[brew-arrow]: https://github.com/Homebrew/homebrew-core/blob/9d83c5b08f3c579d34591dfadbcb91a44d7b890a/Formula/a/apache-arrow.rb
[brew-arrow-glib]: https://github.com/Homebrew/homebrew-core/blob/9d83c5b08f3c579d34591dfadbcb91a44d7b890a/Formula/a/apache-arrow-glib.rb
[brew-azure]: https://github.com/Homebrew/homebrew-core/blob/9d83c5b08f3c579d34591dfadbcb91a44d7b890a/Formula/a/azure-core-cpp.rb
[brew-black]: https://github.com/Homebrew/homebrew-core/blob/9d83c5b08f3c579d34591dfadbcb91a44d7b890a/Formula/b/black.rb
[brew-mmctl]: https://github.com/Homebrew/homebrew-core/blob/9d83c5b08f3c579d34591dfadbcb91a44d7b890a/Formula/m/mmctl.rb
[src-actions]: https://github.com/actions/languageservices/blob/release-v0.3.62/languageserver/package.json
[src-arrow]: https://github.com/apache/arrow/blob/apache-arrow-26.0.1/cpp/README.md
[fuzz-arrow]: https://github.com/google/oss-fuzz/blob/072ab5ee656995a3ba4c86763957bdbf286d38aa/projects/arrow/build.sh
[src-arrow-glib]: https://github.com/apache/arrow/blob/apache-arrow-26.0.1/c_glib/meson.build
[src-azure]: https://github.com/Azure/azure-sdk-for-cpp/blob/azure-core_1.16.5/sdk/core/azure-core/vcpkg.json
[src-azure-release]: https://github.com/Azure/azure-sdk-for-cpp/blob/azure-core_1.16.5/sdk/core/azure-core/CHANGELOG.md
[src-black]: https://github.com/psf/black/blob/26.12.0/pyproject.toml
[pypi-black]: https://pypi.org/pypi/black/26.12.0/json
[src-mmctl]: https://github.com/mattermost/mattermost/blob/v12.1.1/server/cmd/mmctl/README.md
[src-mmctl-module]: https://github.com/mattermost/mattermost/blob/v12.1.1/server/go.mod

## candidate-2026-12-16

Captured at `2026-12-16T00:21:03Z`. The full candidate stays outside Git:
the privacy sweep flagged public input strings in its evidence. Only the
reviewed subset is shipped. The uncompressed candidate SHA-256 is
`e3625ac1b6534bad905188ea2a8f589143ba829c64cb3e7a55aa3af0d46b53fc`.

| Input | Source | SHA-256 |
|---|---|---|
| Homebrew | `https://formulae.brew.sh/api/formula.json` | `968b475fa66e31d781b10cbb283b8fdb06f874bcd6c17f82bfd3c7f3ecc9f64d` |
| OSV merged archive | `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip` | `29b18fea9d45d1f40e88a13b4640271147909de7258fa9a0eefeebb91c40c2f5` |

The candidate records the tap head and all 17 object generations. Reproduce
with the captured inputs and `just advisory-candidate <dir> candidate-2026-12-16 -`
using the **prior** reviewed catalogue `2026-12-05.1`, not the expanded file.

| Candidate status | Pending | Ambiguous | Stale | Total |
|---|---:|---:|---:|---:|
| unique | 359 | 0 | 7 | 366 |
| ambiguous | 0 | 446 | 1 | 447 |
| no-candidate | 7,966 | 0 | 5 | 7,971 |
| Total | 8,325 | 446 | 13 | 8,784 |

Catalogue `2026-12-16.1` adds five mappings to the previous 13. That leaves
8,766 of these 8,784 formulae unmapped (previously 8,771). The 13 existing
rows retain their original decisions, evidence and dates, including one now
ambiguous and five now without a candidate. The stale flags above belong to
the snapshot, not to a new review.

For each addition, the stable archive comes from the repository in the OSV
Git range. The same non-withdrawn OSS-Fuzz entry lists the exact captured
installed version. This evidence supports the package mapping, not a live
query result or a finding on a device.

| Core formula and OSS-Fuzz package | Installed version | OSV record |
|---|---|---|
| espeak-ng | 1.52.0 | OSV-2021-1024 |
| libucl | 0.10.0 | OSV-2021-1261 |
| mruby | 4.1.1 | OSV-2022-599 |
| opensc | 0.27.1 | OSV-2022-1188 |
| radare2 | 6.2.6 | OSV-2022-1137 |

Of the 359 pending unique candidates, 354 remain outside the catalogue:
113 OSS-Fuzz candidates and 241 in ecosystems without a runtime formula
provider route. Generation and refresh do not promote candidates.

## candidate-2026-12-12

Generated from public inputs fetched 2026-12-12T16:44:49Z, with no credential and
no fleet data.

| Input | Source | Detail |
|---|---|---|
| Homebrew formulae | `https://formulae.brew.sh/api/formula.json` | SHA-256 `3a0d0636df601f5af7c8eb668676ff37fa429b5ce64ef0cb45a98d3a32b71ad1`; tap head observed at fetch `9d83c5b08f3c579d34591dfadbcb91a44d7b890a` |
| OSV exports | `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip` | merged archive SHA-256 `e001f52c9aad6f22ff71355dc774a563f7b2ecb825e14a08cc04c2b10a370b6e` |

The OSV archive is the 17 exports below, merged by `just advisory-capture` into one
zip (members renamed `<ecosystem>/<name>`, sorted, fixed timestamps) because the
generator takes one archive. The full `all.zip` is 3.3 GB and over the generator's
512 MiB bound; the `GIT` export (repository-only records) and the distribution
ecosystems carry no package coordinate a formula can map to, so they are left out.

| Ecosystem | Object generation | Bytes | SHA-256 |
|---|---|---:|---|
| OSS-Fuzz | 1797086026035129 | 3173936 | `83606f43428d0ec18aa2d23fb880c6921d3447e5cc41a7283e7b103d30f7244b` |
| PyPI | 1797092315769605 | 38684800 | `465c2bcd46e4e8f90b41d8d6e23f218394f82796c547f1fcf9db156948964faa` |
| npm | 1797086030004462 | 224260591 | `b344095aeb16fbe007c49bc0ba938c98887111fb6f5ce086e9cc2ab01ab1c255` |
| Go | 1797029316438620 | 13356624 | `0eb4fdaa70505f5175d5ad945a04bf4e5fe827fb249e33ecf12acf15d477f924` |
| crates.io | 1797028417831050 | 4117851 | `d4f0b8b84bc87b9370a546ff3545217a7019dca597660ebec3f5d52a23a677ea` |
| RubyGems | 1797064408545174 | 5482744 | `97bc7041a816673c7ab5727b4e8efa693ff1da0a5f40a8b1f4264509f83939db` |
| Maven | 1797036525851212 | 10681900 | `1788e86db3bd567c8c0bf7498d5ea5018653732ac62cecfbe09bc9bdfc9586bd` |
| NuGet | 1797035610042850 | 2930735 | `bdfe9d41ece2ae279787725763e9069bcea7d803c7419e0f94c4ceb59da7d14e` |
| Packagist | 1797092315272991 | 11566841 | `c35e915b3203aa0cf95e92af919d500c21c6610c8afc38a1c903515e33d10aa1` |
| Hex | 1797017598063744 | 1361318 | `7af6e760ba7f415d25a980759fbaabc13552ede7d59cfb4d2bce887ef70f2c9b` |
| Pub | 1792096383969034 | 25896 | `e19f6fa83938e3b5e203086a99ea97da4a676cf645521c137f20ca352701e815` |
| Hackage | 1796593698485654 | 71480 | `bf13b5c401aa3900e01457435d788798ed9d66e25de8d52fa88cb2cc70b8f85b` |
| CRAN | 1788845738705494 | 11944 | `f71c441293f040c6527e0cdaf1cd0196fbd1a23e4ceec1fd47e7f42bd6f3d1c4` |
| opam | 1796703513393843 | 102489 | `b2efab1a66c9286ffe353f31230dcb08854e2bd209c88f0033b2b4841713ef54` |
| SwiftURL | 1797036525693195 | 121860 | `d924dd768e7f66e5479ce258422ff0d97de29aa4d5f0a4dd5221150111566eb0` |
| Julia | 1797027509757076 | 3667137 | `f0bd42862864f6e84c2cfa379649da0c44e2461783709a6b6f8a806314729b2e` |
| GitHub Actions | 1796261619430885 | 120392 | `cf3748f4ccdda7e4f9587c274b0d3bb5e8ef37e3e977ae710b0703094d0c8a86` |

### Counts (8,773 rows, same snapshot)

| Candidate status | Disposition | Rows |
|---|---|---:|
| unique | pending | 359 |
| ambiguous | ambiguous | 442 |
| no-candidate | pending | 7,959 |
| unique | stale | 7 |
| ambiguous | stale | 1 |
| no-candidate | stale | 5 |

The 13 stale rows are the 13 rows of the embedded catalogue: the generator marks a
prior approval stale when its source evidence changed, and never copies it forward.
Approved rows: 0. The 359 unique rows by OSV ecosystem: OSS-Fuzz 118, Go 107, PyPI 70,
crates.io 30, npm 14, Julia 9, NuGet 2, Hex 2, RubyGems 2, Packagist 2, Maven 1,
SwiftURL 1, GitHub Actions 1.

### Reproduce

`just advisory-capture <new dir>` fetches fresh inputs (the OSV objects change
hourly, so digests will differ from the table). With the table's digests, rebuild with
a directory holding `formula.json`, `osv-merged.zip` and `capture.env` (`FETCHED_AT`,
`TAP_HEAD`, `OSV_GENERATION` as in the candidate's snapshot fields), then:

```sh
just advisory-candidate <dir> candidate-2026-12-12 - | cmp - <(zcat internal/advisory/candidates/candidate-2026-12-12.json.gz)
```
