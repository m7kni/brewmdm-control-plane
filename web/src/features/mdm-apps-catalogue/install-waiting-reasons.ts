/**
 * Every fixed waiting reason the install producer records. The server test
 * TestEveryInstallWaitingReasonIsWorded fails when one is missing here.
 */
export const installWaitingReasons: Readonly<Record<string, string>> = {
  'device-not-eligible':
    'This device cannot receive app installs at the moment',
  'delivery-unavailable':
    'The install cannot be sent yet. The server tries again',
  'target-unsupported':
    'This device cannot take this install. Check its system version and enrolment rights',
  'app-declared-elsewhere':
    'Another managed app declaration already covers this app on this device',
  'declaration-not-served':
    'The managed app declaration cannot be sent to this device yet',
  'declaration-refused':
    'The server could not publish the managed app declaration for this device',
  'asset-platform-unsupported':
    'The recorded asset does not support installation on this device',
  'patcher-title-held':
    'Waiting for App Auto-Patch to release this title on the Mac',
}
