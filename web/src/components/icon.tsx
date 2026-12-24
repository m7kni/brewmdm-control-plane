import {
  ArchiveBoxIcon as ArchiveBox,
  ArrowClockwise,
  ArrowCounterClockwise,
  ArrowLeft,
  ArrowUp,
  ArrowsClockwise,
  BookmarkSimple,
  Buildings,
  CaretDown,
  CaretLeft,
  CaretRight,
  CaretUp,
  ChartBar,
  Check,
  CheckCircle,
  ClipboardText,
  Columns,
  Copy,
  Desktop,
  DevicesIcon,
  DotsThree,
  DownloadSimple,
  FileText,
  Fingerprint,
  Funnel,
  Gear,
  Info,
  List,
  LockSimple,
  MagnifyingGlass,
  Minus,
  Package,
  PencilSimple,
  Play,
  Plus,
  Pulse,
  ShieldCheck,
  ShieldWarning,
  SignIn,
  SignOut,
  StopCircle,
  UsersThree,
  WarningCircle,
  WarningDiamond,
  Wrench,
  X,
} from '@phosphor-icons/react'

// Preserve the current callers' names while moving every glyph to one icon set.
const icons = {
  activity: Pulse,
  'chart-column': ChartBar,
  'circle-check-big': CheckCircle,
  'circle-x': WarningCircle,
  'clipboard-list': ClipboardText,
  download: DownloadSimple,
  'file-text': FileText,
  info: Info,
  'log-in': SignIn,
  monitor: Desktop,
  devices: DevicesIcon,
  server: Package,
  settings: Gear,
  'shield-check': ShieldCheck,
  'triangle-alert': WarningDiamond,
  x: X,
  search: MagnifyingGlass,
  refresh: ArrowsClockwise,
  'refresh-target': ArrowClockwise,
  plus: Plus,
  columns: Columns,
  filter: Funnel,
  bookmark: BookmarkSimple,
  overflow: DotsThree,
  back: ArrowLeft,
  copy: Copy,
  'sign-out': SignOut,
  menu: List,
  'caret-down': CaretDown,
  'caret-up': CaretUp,
  'caret-left': CaretLeft,
  'caret-right': CaretRight,
  archive: ArchiveBox,
  stop: StopCircle,
  retry: ArrowCounterClockwise,
  play: Play,
  upgrade: ArrowUp,
  users: UsersThree,
  edit: PencilSimple,
  lock: LockSimple,
  buildings: Buildings,
  fingerprint: Fingerprint,
  wrench: Wrench,
  check: Check,
  minus: Minus,
  error: WarningCircle,
  'shield-warning': ShieldWarning,
} as const

export type IconName = keyof typeof icons
export type IconProps = {
  readonly name: IconName
  readonly size?: number
  readonly className?: string
}

export function Icon({ name, size = 16, className }: IconProps) {
  const Glyph = icons[name]
  return (
    <Glyph
      aria-hidden="true"
      focusable="false"
      weight={
        [
          'back',
          'menu',
          'x',
          'caret-up',
          'caret-down',
          'caret-left',
          'caret-right',
          'upgrade',
        ].includes(name)
          ? 'bold'
          : 'duotone'
      }
      size={size}
      className={className}
    />
  )
}
