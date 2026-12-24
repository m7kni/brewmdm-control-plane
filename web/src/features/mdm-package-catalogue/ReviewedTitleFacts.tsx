import type { CuratedTitle } from './package-catalogue-api'

function architectureText(architecture: string): string {
  switch (architecture) {
    case 'arm64':
      return 'Apple silicon (arm64)'
    case 'x86_64':
      return 'Intel (x86_64)'
    default:
      return architecture
  }
}

/** Reviewed title facts, not evidence of a particular revision or saved policy. */
export function ReviewedTitleFacts({
  title,
}: {
  readonly title: CuratedTitle
}) {
  const { releaseSource, nonFeed } = title
  const distribution = releaseSource ?? nonFeed
  const intake =
    releaseSource !== null
      ? 'Automated release feed'
      : nonFeed?.intake === 'public-archive'
        ? 'Public archive (manual import)'
        : nonFeed?.intake === 'customer-upload'
          ? 'Customer upload'
          : 'No reviewed intake route'
  return (
    <>
      <dl>
        <dt>Intake</dt>
        <dd>{intake}</dd>
        <dt>Platform</dt>
        <dd>{title.platform}</dd>
        <dt>Eligibility source</dt>
        <dd>Verified installer for each release</dd>
        {distribution === undefined ? null : (
          <>
            <dt>Channel</dt>
            <dd>
              {distribution.channel === 'stable'
                ? 'Stable'
                : distribution.channel}
            </dd>
            <dt>Architectures</dt>
            <dd>
              {distribution.architectures.map(architectureText).join(', ') ||
                'Not recorded'}
            </dd>
            <dt>Expected update owner</dt>
            <dd>
              {distribution.updateOwner === 'vendor'
                ? nonFeed === undefined
                  ? 'Vendor'
                  : 'Vendor updater, where enabled'
                : distribution.updateOwner === 'native'
                  ? 'Native catalogue'
                  : 'Another provider'}
            </dd>
          </>
        )}
        {releaseSource === null ? null : (
          <>
            <dt>Discovery source</dt>
            <dd>{new URL(releaseSource.discoveryUrl).hostname}</dd>
          </>
        )}
        {nonFeed === undefined ? null : (
          <>
            <dt>Documented update behaviour</dt>
            <dd>{nonFeed.updateBehaviour}</dd>
            <dt>Enterprise alternative</dt>
            <dd>{nonFeed.enterpriseAlternative}</dd>
          </>
        )}
      </dl>
      {releaseSource !== null ? null : (
        <p>
          Automated release checks and staging are unavailable for this title.
        </p>
      )}
      {nonFeed?.intake === 'public-archive' ? (
        <p>
          On the catalogue item, use Import from the vendor with the public
          archive URL. The signed package inside is verified before it is
          stored.
        </p>
      ) : nonFeed?.intake === 'customer-upload' ? (
        <p>
          Obtain the vendor&apos;s signed package and use Upload and verify on
          the catalogue item.
        </p>
      ) : null}
    </>
  )
}
