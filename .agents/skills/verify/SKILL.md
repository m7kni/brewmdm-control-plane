---
name: verify
description: Verify the BrewMDM console smoke against synthetic loopback fixtures and keep its failure evidence.
---

# Verify the SPA

The console smoke signs in, navigates through the shell and opens the device list and one record.
It does not prove other browser flows. Web unit tests are separate, including those that use Chromium.
Follow [LOOP.md](../../../LOOP.md) for which checks run in hosted CI.

Where workstation checks are permitted, run `just test-console-smoke </dev/null` from the checkout
under test. Use the tool versions in [the browser action](../../../.github/actions/console-browser-tests/action.yml),
[web/package.json](../../../web/package.json) and the [justfile](../../../justfile). Pass `--with-deps`
only when provisioning missing Linux browser libraries is authorised.

Use a free loopback port so the smoke starts its own fixture. Set `BREWMDM_E2E_PORT` to override
4173. The smoke builds the bundle it serves unless you explicitly set `BREWMDM_E2E_PREBUILT=1`;
only do that with a bundle built and checked for this checkout.

Check the exit status and first failed assertion or setup error. Keep the checkout SHA, command
and terminal output. On failure, save the Playwright report and test results, including traces.
In CI use the failure artifact for that run and attempt, not one from an earlier run.
