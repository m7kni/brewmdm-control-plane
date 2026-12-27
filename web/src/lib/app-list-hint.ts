/**
 * Why a Mac can accept an install and never list the app. macOS builds the app
 * list from Spotlight, so without an index it leaves out /Applications.
 */
export const appNotListedCheck =
  'If the app is in /Applications but missing from the app list, Spotlight indexing may be off for the data volume. To check, run mdutil -s /System/Volumes/Data on the Mac.'

// After verification ends, include the remedy. Some callers add a full stop.
export const appNotListedHint = `${appNotListedCheck} If indexing is off, you can turn it on with sudo mdutil -i on /System/Volumes/Data on the Mac`
