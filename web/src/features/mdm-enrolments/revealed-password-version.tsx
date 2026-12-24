export function RevealedPasswordVersion({
  version,
  state,
  label,
}: {
  version: string
  state: string
  label: string
}) {
  return (
    <>
      <p>
        Version {version}, state {label.toLowerCase()}.
      </p>
      {state === 'uncertain' ? (
        <p role="alert">
          The Mac may hold either password. Confirm which one works before
          relying on it.
        </p>
      ) : null}
    </>
  )
}
