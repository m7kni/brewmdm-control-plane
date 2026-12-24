/**
 * Why a Mac can accept an install and never list the app. macOS builds the app
 * list from Spotlight, so without an index it leaves out /Applications. It has no
 * full stop, because one of its readers adds its own.
 */
export const appNotListedHint =
  'If the app is in /Applications but missing from the app list, Spotlight indexing is probably off for the data volume. To check, run mdutil -s /System/Volumes/Data on the Mac. If indexing is off, you can turn it on with sudo mdutil -i on /System/Volumes/Data on the Mac'
