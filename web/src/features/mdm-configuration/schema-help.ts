/** The schema catalogues include Markdown links, literals and list markers. */
export function schemaHelpText(help: string): string {
  return help
    .replace(/\[([^\]\n]+)\]\([^\n)]*\)/gu, '$1')
    .replace(/`([^`\n]+)`/gu, '$1')
    .replace(/\*\*([^*\n]+)\*\*|__([^_\n]+)__/gu, '$1$2')
    .replace(/^([ \t]*)[-*+] +/gmu, '$1• ')
}
