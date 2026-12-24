import { useCallback, useEffect, useId, useRef, useState } from 'react'
import {
  createOwnerApiClient,
  OwnerApiError,
  type PackageAdoptionPage,
} from '../../admin-api'
import {
  Badge,
  Button,
  DataErrorState,
  DataLoadingState,
  Panel,
  Timestamp,
} from '../../components'
import {
  packageAdoptionExplanation,
  packageAdoptionLabel,
  packageAdoptionTone,
} from './device-detail-adoption-presentation'

const api = createOwnerApiClient()

export function PackageAdoptionSection({
  deviceId,
}: {
  readonly deviceId: string
}) {
  const [page, setPage] = useState<PackageAdoptionPage | null>(null)
  const [loading, setLoading] = useState(true)
  const [failure, setFailure] = useState<OwnerApiError | null>(null)
  const generation = useRef(0)
  const title = useId()
  const load = useCallback(async () => {
    const current = ++generation.current
    setLoading(true)
    setFailure(null)
    setPage(null)
    try {
      const value = await api.getPackageAdoption(deviceId)
      if (current === generation.current) setPage(value)
    } catch (error) {
      if (current === generation.current)
        setFailure(error instanceof OwnerApiError ? error : new OwnerApiError())
    } finally {
      if (current === generation.current) setLoading(false)
    }
  }, [deviceId])
  useEffect(() => {
    const generationRef = generation
    const current = generationRef.current
    void Promise.resolve().then(() => {
      if (current === generationRef.current) void load()
    })
    return () => {
      generationRef.current++
    }
  }, [load])
  const conflicts =
    page?.items.filter((item) => item.state === 'conflict' && !item.stale)
      .length ?? 0
  return (
    <section aria-labelledby={title}>
      <header className="fleet-section__header">
        <h2 id={title} className="fleet-section__title">
          Required packages and provenance
        </h2>
        <Button variant="secondary" onClick={() => void load()}>
          Refresh required packages
        </Button>
      </header>
      <p className="fleet-muted">
        Packages the device's delivered policy requires. Adopted packages were
        already installed in the required tap and version window and were taken
        under management without an install. Conflicts are never adopted or
        replaced automatically: each one waits for your decision.
      </p>
      {loading ? (
        <DataLoadingState label="Loading required packages" rows={4} />
      ) : failure !== null ? (
        <DataErrorState
          subject="required packages"
          unchanged="Required-package provenance is unavailable. Nothing older is shown."
          statusCode={failure.status ?? undefined}
          failure={failure.failure ?? undefined}
          action={
            <Button variant="secondary" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : page === null || page.items.length === 0 ? (
        <Panel>
          <p>
            No required packages have been evaluated for this device. Adoption
            is recorded when the device reports inventory after receiving a
            policy that requires packages.
          </p>
        </Panel>
      ) : (
        <Panel>
          {conflicts > 0 ? (
            <p role="status">
              {conflicts === 1
                ? '1 required package needs a decision.'
                : `${conflicts} required packages need a decision.`}
            </p>
          ) : null}
          <table className="fleet-table">
            <thead>
              <tr>
                <th scope="col">Package</th>
                <th scope="col">Provenance</th>
                <th scope="col">Detail</th>
                <th scope="col">Last confirmed</th>
              </tr>
            </thead>
            <tbody>
              {page.items.map((item) => (
                <tr key={`${item.kind}:${item.identity}`}>
                  <td>
                    {item.identity}{' '}
                    <span className="fleet-muted">({item.kind})</span>
                  </td>
                  <td>
                    <Badge tone={packageAdoptionTone(item)} dot>
                      {packageAdoptionLabel(item)}
                    </Badge>
                  </td>
                  <td>
                    {packageAdoptionExplanation(item)}
                    {item.stale ? (
                      <>
                        {' '}
                        <strong>
                          Evidence is stale, so this is not counted until the
                          device reports fresh inventory.
                        </strong>
                      </>
                    ) : null}
                  </td>
                  <td>
                    <Timestamp
                      value={{ kind: 'rfc3339', value: item.confirmedAt }}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>
      )}
    </section>
  )
}
