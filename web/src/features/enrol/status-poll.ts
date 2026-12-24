/** How long the page waits after one status read before it makes the next. */
export const enrolmentPollMs = 5000

type Visibility = Pick<
  Document,
  'visibilityState' | 'addEventListener' | 'removeEventListener'
>

/**
 * Repeats a check while the tab is on screen. Reads never overlap, a hidden tab
 * reads nothing and reads again as soon as it is shown, and a failed read is
 * tried again at the next turn. The returned function stops it.
 */
export function pollWhileVisible(
  check: () => Promise<void>,
  view: Visibility = document,
): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined
  let reading = false
  let stopped = false
  const schedule = () => {
    clearTimeout(timer)
    if (stopped || view.visibilityState === 'hidden') return
    timer = setTimeout(run, enrolmentPollMs)
  }
  const run = () => {
    if (reading || stopped) return
    reading = true
    const done = () => {
      reading = false
      schedule()
    }
    void check().then(done, done)
  }
  const onVisibility = () => {
    clearTimeout(timer)
    if (view.visibilityState !== 'hidden') run()
  }
  view.addEventListener('visibilitychange', onVisibility)
  schedule()
  return () => {
    stopped = true
    clearTimeout(timer)
    view.removeEventListener('visibilitychange', onVisibility)
  }
}
