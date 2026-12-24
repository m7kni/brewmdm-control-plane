# brewmdm-fleet

The fleet-as-code command ships in the same versioned Linux control-plane OCI
image at `/usr/local/bin/brewmdm-fleet`, for the server image's amd64 and arm64
platforms. Select the image by its reviewed digest. The default image entrypoint
remains the server; choose the fleet command explicitly when invoking the client.

Build a native client from this source revision with
`just build-fleet /your/output/brewmdm-fleet`. Darwin export requires cgo for the
native ACL check; a Darwin build without cgo refuses export. A source build is
not a separately published or signed macOS artifact.

Use `brewmdm-fleet --help` for commands and `brewmdm-fleet <command> --help`
for flags. The command manages fleet configuration. Use the
[automation API](../../docs/agent-credentials.md#use-a-generated-client)
for device lists, script runs and reports.

Credentials are read from local files. Use a token with the scope for the
operation: `fleet-config:export`, `fleet-config:plan`, or `fleet-config:apply`.
The server must be an HTTPS origin. Redirects and automatic retries are refused.

```sh
brewmdm-fleet export --server https://console.example.test --token-file /absolute/export.token --tree /absolute/new-tree --source-revision 0123456789abcdef0123456789abcdef01234567
brewmdm-fleet validate --tree /absolute/new-tree
brewmdm-fleet plan --server https://console.example.test --token-file /absolute/plan.token --tree /absolute/new-tree --plan-file /absolute/reviewed-plan.json
brewmdm-fleet diff --plan-file /absolute/reviewed-plan.json
brewmdm-fleet apply --server https://console.example.test --token-file /absolute/apply.token --plan-file /absolute/reviewed-plan.json --plan-digest DIGEST_FROM_REVIEW --idempotency-key-file /absolute/replay-key
```

For the repository and environment saved in Settings, replace `--tree PATH`
on `plan` with `--git`. See [Configuration from Git](../../docs/configuration-from-git.md#plan-and-apply-from-the-command-line).

Add `--json` to plan or diff for machine-readable server plans. Help and
success exit with 0. Errors exit with 1 and write to standard error.
With `--json`, read `error` on standard output for a failure and check
`status` for an HTTP refusal. Export defaults
to complete scope; `--scope-file` accepts the server's explicit scope JSON.
A static group with a device that has no agent is exported by serial number, so keep
that tree private. An export that would lose a member is refused, and the message
names the group. See [static groups in an export](../../docs/configuration-from-git.md#static-groups-in-an-export).
Export directories and plan artifact files must be new. Commit and review an
export before adopting it.

A plan artifact contains the exact uploaded root and resource bytes alongside
the server plan. The saved diff is checked against the plan digest before rendering or apply.
Apply reads this artifact, never the current tree or a repository ref. Replaying uses the same artifact, digest, and idempotency-key file. A new
reviewed request needs a new key. Only an explicit `desiredState: "absent"`
resource requests deletion; omission does not.

Local validation uses the same strict codec and numeric authorities as the
server. It refuses symlinks, unlisted resource files, nonregular files, changed
files, unsafe paths and Unicode, duplicate members or paths, and invalid domain
semantics. Use physical directory paths where a system temp directory is an
alias. Human diffs quote strings as ASCII so controls cannot change the terminal
layout. API failures report status, safe error code, and validated retry-after;
they never print raw upstream messages or bearer material.

The client uses a fresh HTTP/1 connection per explicit operation. It does not
negotiate HTTP/2, whose transport may replay refused streams automatically.
Directory acquisition pins each path component before reading or writing.
Each acquired directory inode is the authority. Every handle and parent-relative
edge must retain that identity and mode through completion. A transient ancestor
rename restored to the original inode cannot redirect pinned handles; unrelated
ancestor directory-entry metadata changes do not invalidate a read. Source file
identity, content bounds and kernel change-time checks remain strict.

Export requires ancestors owned by the current user or root, without group or
other write access (root/user-owned sticky ancestors are allowed). Darwin also
refuses allow ACLs and requires a cgo build to check native ACLs; a Darwin binary
built without cgo refuses export. The boundary excludes privileged attackers,
other processes with the same user identity, and malicious filesystems. Existing
destinations, including the filesystem root, are refused before writing.
