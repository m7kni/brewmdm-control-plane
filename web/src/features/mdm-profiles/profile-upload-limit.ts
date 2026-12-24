import limits from '../../../../api/mdm-settings-limits.v1.json' with { type: 'json' }

// The size bound of one raw profile is the one the server enforces
// (api/mdm-settings-limits.v1.json), the only source of a protocol bound.
export const profileUploadBytes: number = limits.profileUploadBytes

export function profileTooLarge(sizeBytes: number): boolean {
  return sizeBytes > profileUploadBytes
}

export function profileTooLargeMessage(): string {
  return `The profile is larger than the ${String(profileUploadBytes / 1048576)} MiB limit.`
}
