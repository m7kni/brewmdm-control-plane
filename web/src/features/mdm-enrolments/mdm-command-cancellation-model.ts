export function mdmCommandCancellationAction(
  state: string,
  mayCancel: boolean,
  current: boolean,
): 'cancel' | 'sent' | 'none' {
  if (state === 'sent') return 'sent'
  if (mayCancel && current && (state === 'queued' || state === 'deferred'))
    return 'cancel'
  return 'none'
}
