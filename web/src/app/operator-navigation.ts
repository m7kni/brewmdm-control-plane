import {
  consoleRoutes,
  consoleRouteVisible,
  type ConsoleRouteDefinition,
} from './route-manifest.ts'

type RouteId = (typeof consoleRoutes)[number]['id']
interface Task {
  readonly title: string
  readonly pages: readonly RouteId[]
}

// Route families own stable URLs, redirects and landing rules. A task groups
// related pages without granting access to a sibling or rewriting its address.
export const tasks = {
  Home: [{ title: 'Home', pages: ['dashboard'] }],
  Devices: [
    { title: 'All devices', pages: ['fleet', 'mdm-enrolments'] },
    { title: 'Groups', pages: ['fleet-groups'] },
    {
      title: 'Add devices',
      pages: [
        'fleet-enrollment',
        'ade-devices',
        'migration-waves',
        'enrolment-preauthorisations',
      ],
    },
    { title: 'People', pages: ['directory-users'] },
    { title: 'Certificates', pages: ['fleet-certificates'] },
    { title: 'Attributes', pages: ['custom-attributes'] },
    { title: 'Administrator passwords', pages: ['mdm-local-admin'] },
  ],
  Configuration: [
    {
      title: 'Profiles and declarations',
      pages: ['mdm-configuration', 'mdm-configuration-rollouts'],
    },
    {
      title: 'Scripts and checks',
      pages: ['managed-scripts', 'check-policies'],
    },
    { title: 'Commands', pages: ['vetted-commands'] },
    { title: 'Compare with Git', pages: ['library-change-review'] },
  ],
  Software: [
    { title: 'Installed', pages: ['packages', 'licences'] },
    {
      title: 'Catalogue',
      pages: [
        'mdm-apps-catalogue',
        'mdm-package-catalogue',
        'brewfiles',
        'taps',
      ],
    },
    {
      title: 'Updates',
      pages: [
        'patch-report',
        'third-party-patcher',
        'version-locks',
        'lifecycle-deadlines',
        'upgrade-safety',
      ],
    },
    { title: 'Requests', pages: ['requests'] },
    { title: 'Rules', pages: ['policy', 'policy-terms', 'brew-configuration'] },
  ],
  Security: [
    { title: 'Compliance', pages: ['compliance-overview', 'mdm-posture'] },
    { title: 'Vulnerabilities', pages: ['vulnerabilities'] },
    { title: 'OS updates', pages: ['mdm-update-latest', 'ubuntu-updates'] },
    {
      title: 'Standards',
      pages: ['conformance', 'mdm-baseline', 'benchmarks'],
    },
    {
      title: 'Auto-fix',
      pages: ['remediation', 'maintenance-windows', 'remediation-settings'],
    },
  ],
  Activity: [
    { title: 'Operations', pages: ['operations'] },
    { title: 'Homebrew commands', pages: ['commands'] },
    { title: 'Audit log', pages: ['audit-export'] },
    { title: 'Reports', pages: ['reports', 'command-analytics', 'exports'] },
  ],
  Settings: [
    {
      title: 'Setup',
      pages: [
        'settings-setup',
        'organisation',
        'mdm-service-certificates',
        'enrolment-identity-issuer',
        'policy-signing-key',
        'apps-books-setup',
      ],
    },
    { title: 'Push certificate', pages: ['mdm-onboarding'] },
    {
      title: 'All settings',
      pages: ['settings-directory', 'runtime-settings', 'notifications'],
    },
    {
      title: 'People and roles',
      pages: ['access', 'authentication', 'api-tokens'],
    },
    { title: 'Governance', pages: ['governance', 'endpoint-secrets'] },
    { title: 'Agent releases', pages: ['releases'] },
    { title: 'System', pages: ['system', 'diagnostics-level'] },
  ],
} as const satisfies Record<string, readonly Task[]>

export type OperatorSection = keyof typeof tasks
export const operatorSections = Object.keys(tasks) as OperatorSection[]
const homes = new Map<string, { section: OperatorSection; task: Task }>()
for (const section of operatorSections) {
  for (const task of tasks[section]) {
    for (const id of task.pages) homes.set(id, { section, task })
  }
}
const pages = new Map<string, ConsoleRouteDefinition>(
  consoleRoutes.map((route) => [route.id, route]),
)

export function operatorPage(route: Pick<ConsoleRouteDefinition, 'id'>) {
  const tab = pages.get(route.id)?.tab
  return homes.has(route.id)
    ? route.id
    : route.id === 'ubuntu-update-detail'
      ? 'ubuntu-updates'
      : (tab ?? route.id)
}
export function operatorHome(
  route: Pick<ConsoleRouteDefinition, 'id'> | undefined,
) {
  return route && homes.get(operatorPage(route))
}
type Permits = Parameters<typeof consoleRouteVisible>[1]

// These are filtered views, not additional destinations or grants.
export const taskViews = [
  {
    section: 'Security',
    target: 'mdm-posture',
    suffix: '#posture-group-exceptions',
    label: 'Exceptions',
    id: 'posture-exceptions',
  },
  {
    section: 'Activity',
    target: 'operations',
    suffix: '?state=completed-with-failures',
    label: 'Failed operations',
    id: 'failed-operations',
  },
] as const satisfies readonly {
  section: OperatorSection
  target: RouteId
  suffix: string
  label: string
  id: string
}[]

export function visibleTaskViews(permits: Permits, scoped: boolean) {
  return taskViews.flatMap((view) => {
    const page = pages.get(view.target)
    return page && consoleRouteVisible(page, permits, scoped)
      ? [{ ...view, path: page.path + view.suffix }]
      : []
  })
}
export function visibleTasks(
  section: OperatorSection,
  permits: Permits,
  scoped: boolean,
) {
  const groups: readonly Task[] = tasks[section]
  return groups.flatMap(({ title, pages: ids }) => {
    const visible = ids.flatMap((id) => {
      const page = pages.get(id)
      return page && consoleRouteVisible(page, permits, scoped) ? [page] : []
    })
    const [first, ...rest] = visible
    if (!first) return []
    // Do not label a fallback with the name of a page the role cannot open.
    return [{ title: first.id === ids[0] ? title : first.label, first, rest }]
  })
}
export function operatorDestinations(permits: Permits, scoped: boolean) {
  // A secondary page such as Ubuntu history is still reachable, but must
  // not displace the principal landing page for a scoped operations role.
  const linksBySection = operatorSections.flatMap((section) => {
    const links = visibleTasks(section, permits, scoped).flatMap((g) => [
      g.first,
      ...g.rest,
    ])
    const target =
      links.find((page) => page.navigation && !page.shortcut) ?? links[0]
    return target
      ? [
          {
            section,
            path: target.path,
            primary: links.some((page) => page.navigation),
          },
        ]
      : []
  })
  return linksBySection.sort((a, b) => Number(b.primary) - Number(a.primary))
}
