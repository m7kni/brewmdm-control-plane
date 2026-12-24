export function deviceCountText(count: number): string {
  return `${count} ${count === 1 ? 'device' : 'devices'}`
}
