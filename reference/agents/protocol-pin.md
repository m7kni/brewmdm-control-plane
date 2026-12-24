# Protocol pin

The `protocol` revision is pinned in `go.mod`, the two `go.sum` lines for it, and as full SHAs in
`.github/workflows/ci.yml`, `.github/workflows/ci-image.yml`, `.github/actions/console-browser-tests/action.yml` and
`.github/actions/go-test-env/action.yml` (each job asserts `rev-parse HEAD`; the actions hold the browser
and Go test jobs' pins, shared by `ci.yml` and the nightly workflow).
A repin touching only `go.mod` fails CI, and so does one that misses a file. Count the sites, never trust a written number:

```sh
rg --hidden -io -F <full-sha> . -g '!docs/history/**' | wc -l
rg --hidden -io -F <12-char-prefix> . -g '!docs/history/**' | wc -l
```

The prefix count includes the full-SHA count; the pseudo-version-only count is the difference. Without `--hidden`, `rg` finds none of the CI pins.
**Never write a full protocol SHA into prose here**: the counter counts it. Cite short prefixes. A
repin proves this repo compiles against the revision, not that it reads a changed field; say which.
