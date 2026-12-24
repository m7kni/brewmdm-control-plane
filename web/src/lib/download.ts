// Browsers start a download asynchronously after anchor.click(). Revoking the
// object URL in the same tick can drop the download, so the revoke is deferred.
export const downloadRevokeDelayMs = 1000

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.style.display = 'none'
  document.body.appendChild(link)
  try {
    link.click()
  } finally {
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), downloadRevokeDelayMs)
  }
}

export function downloadCSV(filename: string, content: string) {
  downloadBlob(
    new Blob([content], { type: 'text/csv;charset=utf-8' }),
    filename,
  )
}
