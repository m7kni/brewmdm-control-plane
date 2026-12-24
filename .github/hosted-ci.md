# Protecting pull request checks

Keep `ci-success` and `pr-metadata-success` required on `main`. Require
[Workflow policy](workflows/workflow-policy.yml) from a protected revision in an organisation
ruleset. Its job is called `Trusted workflow lint`. A pull request can supply a job with the same
name, so requiring the status name alone does not protect the check.

Use GitHub-hosted `ubuntu-24.04` runners. Keep repository and private runners unavailable to public
pull requests. Require approval for outside collaborators, review workflow changes before approval
and give fork runs a read-only token without secrets. Keep deployment permissions off pull request
refs.

## Updating the policy

The check reads the [policy](workflow-policy/policy.json), [runner configuration](actionlint.yaml)
and policy scripts from the first parent of the pull request merge commit. It inspects workflows and
action manifests from the merge commit. Use literal YAML because the collector rejects aliases and
explicit tags.

A shared pull request workflow must be pinned to a commit on the shared repository's `main` branch.
If its contents change, check that the job still takes its runner from the caller and needs only
read permissions. Record the approved file's Git blob ID under `audited_workflows`. Merge that
approval before changing the caller's pin. Remove an old ID once no caller needs it. This repository
needs no runner exceptions.

The collector and its self-test come from `rknightion/.github`. Make changes to them upstream. Land
the policy, scripts and runner configuration on the base branch before enabling the caller.

Verify the ruleset with an approved fork pull request. Check the runner and all three results on
the same revision. Confirm that a policy failure blocks merging even if the pull request removes
the job.
