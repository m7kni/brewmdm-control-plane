const appSettingsType = 'com.apple.configuration.app.settings'

// Separate what BrewMDM validates from what macOS enforces.
export function AgentBinariesNote({
  payloadType,
}: {
  readonly payloadType: string
}) {
  if (payloadType !== appSettingsType) return null
  return (
    <section
      aria-label="Binary rules"
      className="flex flex-col gap-1 border-b border-border py-3 text-sm text-ink-muted"
    >
      <p className="m-0">
        On a Mac, BrewMDM keeps its own agent running. Saving adds a rule with
        the BrewMDM Team ID, YU65KTP3N8, to Allowed binaries if it is not there;
        this form does not show the added rule. A deny rule that could match the
        agent is refused. A deny rule with a code directory hash also needs the
        binary&apos;s exact Team ID or signing ID.
      </p>
      <p className="m-0">
        Most Homebrew bottles are signed ad hoc and have no Team ID. The macOS
        27.3 schema accepts an allow rule by code directory hash and a deny rule
        by signing ID. BrewMDM has no device results for these ad hoc launch
        cases on macOS 27.0 to 27.2.
      </p>
      <p className="m-0">
        Apple&apos;s macOS 27.3 enterprise notes say: &ldquo;Adhoc signed apps
        are now allowed when restricting the ability to launch apps using an
        app.settings configuration.&rdquo;
      </p>
      <p className="m-0">
        Observed on one macOS 27.3 virtual machine, not a physical Mac: under an
        allow list, an unlisted ad-hoc-signed binary was killed at launch, one
        allowed by code directory hash ran, and one allowed by hash but denied
        by signing ID was killed, so the deny rule took effect.
      </p>
      <p className="m-0">
        Warning: on that build an allow list did not stop two unlisted
        command-line programs with Developer ID signatures. Do not rely on an
        allow list alone to block them. The cause is unknown.
      </p>
      <p className="m-0">
        Not tested: a physical Mac, macOS 27.0 to 27.2, Intel, Homebrew bottles
        themselves, app bundles, path prefixes and what a user sees. Verify
        these cases on the target build before relying on the rules.
      </p>
    </section>
  )
}
