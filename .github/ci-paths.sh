#!/usr/bin/env bash
# The workflow passes the NUL-delimited merge delta to the copy on the base commit.
set -euo pipefail
docs_only=true
run_web=false
run_python=false
run_docs=false
run_image_rehearsal=false
run_custody=false
known_paths=true
while IFS= read -r -d '' file; do
    case "$file" in
        docs/*.md|AGENTS.md) run_docs=true; continue ;;
        *) docs_only=false ;;
    esac
    case "$file" in
        docs/*|docs.toml) run_docs=true ;;
        db/migrations/*|db/schema/*) run_custody=true ;;
        web/*|workers/*|api/*|internal/webui/*|.github/actions/console-browser-tests/*) run_web=true ;;
        # Console tests also read shared fixtures and CSV headings directly.
        internal/*/testdata/*|internal/*-limits.v1.json|internal/report/csv_columns.json) run_web=true ;;
        internal/sbom/validation/VALIDATORS.lock|internal/sbom/validation/provision-linux-tools.sh) run_image_rehearsal=true ;;
        db/queries/*.sql|cmd/*/README.md|internal/availabilityindex/embedded/registry.v1|internal/availabilityindex/embedded/registry.v1.sha256) ;;
        tools/availabilityfeeds/*.py) run_python=true ;;
        reference/agents/*.md|SECURITY.md) run_docs=true ;;
        Dockerfile) run_web=true; run_image_rehearsal=true ;;
        go.mod|go.sum|.dockerignore|tools/imageverify/*) run_image_rehearsal=true ;;
        pyproject.toml|uv.lock|.python-version|.github/python/*|scripts/*) run_python=true ;;
        internal/*.go|cmd/*.go|tools/*.go|spec/*|README.md|CONTRIBUTING.md|CHANGELOG.md|.release-please-manifest.json) ;;
        *)
            # Include changes to this policy and to the justfile that selects Go tests.
            known_paths=false
            run_web=true
            run_python=true
            run_docs=true
            run_image_rehearsal=true
            run_custody=true
            break
            ;;
    esac
    if [[ "$file" == *.py ]]; then run_python=true; fi
done
{
    echo "docs_only=$docs_only"
    echo "run_web=$run_web"
    echo "run_python=$run_python"
    echo "run_docs=$run_docs"
    echo "run_image_rehearsal=$run_image_rehearsal"
    echo "run_custody=$run_custody"
    echo "known_paths=$known_paths"
} >> "$GITHUB_OUTPUT"
echo "::notice::CI paths: docs_only=$docs_only run_web=$run_web run_python=$run_python run_docs=$run_docs run_custody=$run_custody"
