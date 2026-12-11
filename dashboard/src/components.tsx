import { useEffect, useRef, useState } from 'react'
import {
  AlertCircle, Check, ChevronDown, ChevronRight, Clock3, type LucideIcon,
  RefreshCw, X,
} from 'lucide-react'
import {
  createColumnHelper, flexRender, getCoreRowModel, useReactTable,
} from '@tanstack/react-table'
import { decisions, ranges, type Action, type Evaluation, type Range } from './api'

const dateTime = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC', day: '2-digit', month: 'short', year: 'numeric',
  hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
})
export const integer = new Intl.NumberFormat('en-US')
const shortDate = new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'short' })
const clock = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
})

export function utc(value: string) {
  return `${dateTime.format(new Date(value)).replace(',', '')} UTC`
}

const reasons: Record<string, string> = {
  PEER_UNAUTHORIZED: 'Unauthorized SIP peer',
  PEER_IP_REPUTATION_MATCH: 'Peer IP reputation match',
  CLAIMED_NUMBER_CONFIRMED_FRAUD: 'Claimed number linked to fraud',
  CLAIMED_SIP_DOMAIN_REPUTATION_MATCH: 'Claimed SIP domain reputation match',
  CALLER_NUMBER_MISSING: 'Caller number missing',
  IDENTITY_VERIFICATION_FAILED: 'Identity verification failed',
  VERIFIED_NUMBER_MISMATCH: 'Verified number mismatch',
  REQUIRED_CHECK_UNAVAILABLE: 'Required check unavailable',
  REQUIRED_CHECK_TIMEOUT: 'Required check timed out',
  CLAIMED_CALLER_RATE_HIGH: 'High claimed caller rate',
  PEER_CALL_RATE_HIGH: 'High peer call rate',
  NUMBER_RULE_REPUTATION_MATCH: 'Caller number matched a reputation rule',
  NUMBER_RULE_VERIFICATION_REQUIRED: 'Caller number rule requires verification',
  DOMAIN_RULE_REPUTATION_MATCH: 'SIP domain matched a reputation rule',
  DOMAIN_RULE_VERIFICATION_REQUIRED: 'SIP domain rule requires verification',
}

function humanize(value: string) {
  const [first = '', ...rest] = value.toLowerCase().split('_')
  return [first.charAt(0).toUpperCase() + first.slice(1), ...rest].join(' ')
}

const decisionIcons: Record<Action, LucideIcon> = { allow: Check, verify: AlertCircle, warning: X }

export function DecisionBadge({ action }: { action: Action }) {
  const Icon = decisionIcons[action]
  return <span className={`badge ${action}`}>
    <Icon size={15} aria-hidden="true" />
    {decisions.find((decision) => decision.value === action)?.label}
  </span>
}

export function RangePicker({ value, onChange }: { value: Range; onChange: (value: Range) => void }) {
  return <label className="select-wrap range-picker">
    <span className="sr-only">Time range</span>
    <select value={value} onChange={(event) => onChange(event.currentTarget.value as Range)}>
      {ranges.map((range) => <option key={range.value} value={range.value}>{range.label}</option>)}
    </select>
    <ChevronDown size={17} aria-hidden="true" />
  </label>
}

export function RefreshButton({ busy, onClick, label = 'Refresh' }: {
  busy: boolean; onClick: () => void; label?: string
}) {
  return <button type="button" className="button primary" onClick={onClick} disabled={busy} aria-busy={busy}>
    <RefreshCw size={18} className={busy ? 'spinning' : ''} aria-hidden="true" />
    {label}
  </button>
}

export function QueryMessage({ loading, error, retry }: {
  loading: boolean; error: Error | null; retry: () => void
}) {
  return loading
    ? <div className="query-message" role="status"><RefreshCw size={19} className="spinning" /> Loading…</div>
    : <div className="query-message" role="alert">
      <AlertCircle size={19} /> {error?.message ?? 'Could not load this data.'}
      <button type="button" className="text-button" onClick={retry}>Retry</button>
    </div>
}

export function RefreshError({ error }: { error: Error | null }) {
  return error ? <p className="refresh-error" role="status">Refresh failed. Showing the last loaded data.</p> : null
}

const column = createColumnHelper<Evaluation>()
const columns = [
  column.accessor('recorded_at', {
    header: 'Timestamp',
    cell: ({ getValue }) => {
      const value = getValue()
      const date = new Date(value)
      return <time dateTime={value}>
        <span className="timestamp-full">{utc(value)}</span>
        <span className="timestamp-compact" aria-hidden="true">
          <span>{shortDate.format(date)}</span><span>{clock.format(date)} UTC</span>
        </span>
      </time>
    },
  }),
  column.accessor('trunk', { header: 'Trunk' }),
  column.accessor('action', {
    header: 'Proposed action',
    cell: ({ getValue }) => <DecisionBadge action={getValue()} />,
  }),
  column.accessor('risk_score', { header: 'Risk score', cell: ({ getValue }) => getValue() ?? '—' }),
  column.accessor('reason_codes', {
    header: 'Top reason',
    cell: ({ getValue }) => {
      const code = getValue()?.[0]
      return code ? reasons[code] ?? humanize(code) : '—'
    },
  }),
]

const callColumns = columns.map((entry) => entry.header === 'Trunk' ? column.accessor('caller', { header: 'Caller' }) : entry)

export function EvaluationsTable({ items, label, emptyText }: {
  items: Evaluation[]; label: string; emptyText: string
}) {
  const [selected, setSelected] = useState<Evaluation | null>(null)
  const table = useReactTable({
    data: items, columns: items.some(({ caller }) => caller) ? callColumns : columns, getCoreRowModel: getCoreRowModel(),
  })
  const hasRows = items.length > 0
  return <>
    <div className="table-scroll" tabIndex={0} role="region" aria-label={label}>
      <table>
        <thead>{table.getHeaderGroups().map((group) => <tr key={group.id}>
          {group.headers.map((header) => <th scope="col" key={header.id}>
            {flexRender(header.column.columnDef.header, header.getContext())}
          </th>)}
          <th scope="col"><span className="sr-only">Details</span></th>
        </tr>)}</thead>
        <tbody>{table.getRowModel().rows.map((row) => <tr key={row.id} onClick={() => setSelected(row.original)}>
          {row.getVisibleCells().map((cell) => <td key={cell.id}>
            {flexRender(cell.column.columnDef.cell, cell.getContext())}
          </td>)}
          <td className="row-detail">
            <button type="button" className="icon-button" aria-label={`View evaluation ${row.original.request_id}`}>
              <ChevronRight size={17} aria-hidden="true" />
            </button>
          </td>
        </tr>)}</tbody>
      </table>
    </div>
    {hasRows ? null : <p role="status" className="table-empty">{emptyText}</p>}
    {selected ? <EvaluationDialog row={selected} onDismiss={() => setSelected(null)} /> : null}
  </>
}

function EvaluationDialog({ row, onDismiss }: { row: Evaluation; onDismiss: () => void }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const dialog = ref.current
    if (dialog && !dialog.open) dialog.showModal()
  }, [])
  const detail = [
    ...(row.caller ? [['Caller', row.caller], ['Called', row.called ?? '—']] : []),
    ['Trunk', row.trunk],
    ['Risk score', row.risk_score === null ? 'Unavailable' : `${row.risk_score} / 100`],
    ['Evaluation status', row.status ? humanize(row.status) : '—'],
    ['Policy version', row.policy_version || '—'],
    ['Observed at', utc(row.observed_at)],
    ['Recorded at', utc(row.recorded_at)],
  ]
  return <dialog ref={ref} className="detail-dialog" onClose={onDismiss} aria-labelledby="evaluation-title">
    <div className="detail-header">
      <div><h2 id="evaluation-title">Evaluation details</h2><p className="record-id">{row.request_id}</p></div>
      <button type="button" className="icon-button" aria-label="Close details" onClick={() => ref.current?.close()}>
        <X size={21} aria-hidden="true" />
      </button>
    </div>
    <div className="detail-summary">
      <DecisionBadge action={row.action} />
      <span><Clock3 size={15} aria-hidden="true" /> {row.duration_ms} ms</span>
    </div>
    <dl className="detail-grid">
      {detail.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
    </dl>
    <h3>Reason codes</h3>
    {row.reason_codes?.length ? <ul className="reason-codes">
      {row.reason_codes.map((code) => <li key={code}>
        <span>{reasons[code] ?? humanize(code)}</span><code>{code}</code>
      </li>)}
    </ul> : <p className="muted">No reason codes recorded.</p>}
    <h3>Detector checks</h3>
    <dl className="check-list">
      {Object.entries(row.checks ?? {}).sort(([a], [b]) => a.localeCompare(b)).map(([check, status]) =>
        <div key={check}><dt>{humanize(check)}</dt><dd>{humanize(status)}</dd></div>)}
    </dl>
  </dialog>
}
