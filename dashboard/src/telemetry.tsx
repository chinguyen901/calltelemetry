import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createColumnHelper, flexRender, getCoreRowModel, useReactTable } from '@tanstack/react-table'
import { ChevronRight, Trash2, X } from 'lucide-react'
import { useCanEdit } from './account'
import { blacklistQuery, removeListed, telemetryQuery, type BlacklistEntry, type TelemetryEvent } from './api'
import { QueryMessage, RefreshButton, RefreshError, utc } from './components'

const knownDecisions = new Set(['allow', 'verify', 'warning'])

function AlertBadge({ level }: { level: string }) {
  const tone = knownDecisions.has(level) ? level : 'neutral'
  return <span className={`badge ${tone}`}><span className={`dot ${tone}`} />{level || 'unknown'}</span>
}

const column = createColumnHelper<TelemetryEvent>()
const columns = [
  column.accessor('received_at', {
    header: 'Received',
    cell: ({ getValue }) => <time dateTime={getValue()}>{utc(getValue())}</time>,
  }),
  column.accessor('caller', { header: 'Caller' }),
  column.accessor('called', { header: 'Called' }),
  column.accessor('alert_lvl', {
    header: 'Alert level',
    cell: ({ getValue }) => <AlertBadge level={getValue()} />,
  }),
]

function TelemetryTable({ items }: { items: TelemetryEvent[] }) {
  const [selected, setSelected] = useState<TelemetryEvent | null>(null)
  const table = useReactTable({ data: items, columns, getCoreRowModel: getCoreRowModel() })
  return <>
    <div className="table-scroll" tabIndex={0} role="region" aria-label="Telemetry events">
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
            <button type="button" className="icon-button" aria-label={`View details for ${row.original.caller}`}>
              <ChevronRight size={17} aria-hidden="true" />
            </button>
          </td>
        </tr>)}</tbody>
      </table>
    </div>
    {items.length > 0 ? null : <p role="status" className="table-empty">No telemetry events reported yet.</p>}
    {selected ? <TelemetryDialog row={selected} onDismiss={() => setSelected(null)} /> : null}
  </>
}

function TelemetryDialog({ row, onDismiss }: { row: TelemetryEvent; onDismiss: () => void }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const dialog = ref.current
    if (dialog && !dialog.open) dialog.showModal()
  }, [])
  return <dialog ref={ref} className="detail-dialog" onClose={onDismiss} aria-labelledby="telemetry-title">
    <div className="detail-header">
      <div><h2 id="telemetry-title">Telemetry event</h2><p className="record-id">{row.caller} → {row.called}</p></div>
      <button type="button" className="icon-button" aria-label="Close details" onClick={() => ref.current?.close()}>
        <X size={21} aria-hidden="true" />
      </button>
    </div>
    <div className="detail-summary">
      <AlertBadge level={row.alert_lvl} />
      {row.details.analysis?.monitor_decision
        ? <span className="monitor-result">With monitored checks enforced: <AlertBadge level={row.details.analysis.monitor_decision} />
          ({row.details.analysis.monitor_score ?? 0} points)</span> : null}
    </div>
    <h3>Output JSON</h3>
    <pre className="telemetry-json">{JSON.stringify(
      {
        caller: row.caller, called: row.called,
        analytics: {
          alert_lvl: row.alert_lvl,
          details: {
            call_id: row.details.call_id, trunk: row.details.trunk, checked_at: row.details.checked_at,
            duration_seconds: row.details.duration_seconds, analysis: row.details.analysis,
          },
        },
      },
      null, 2,
    )}</pre>
    {row.details.raw || row.details.normalized || row.details.analysis ? <>
      <h3>Raw SIP headers</h3>
      <pre className="telemetry-json">{JSON.stringify(row.details.raw, null, 2)}</pre>
      <h3>Normalized</h3>
      <pre className="telemetry-json">{JSON.stringify(row.details.normalized, null, 2)}</pre>
      <h3>Analysis</h3>
      <pre className="telemetry-json">{JSON.stringify(row.details.analysis, null, 2)}</pre>
    </> : <>
      <h3>Details</h3>
      <pre className="telemetry-json">{JSON.stringify(row.details, null, 2)}</pre>
    </>}
  </dialog>
}

function BlacklistTable({ items, kind }: { items: BlacklistEntry[]; kind: 'number' | 'network' }) {
  const queryClient = useQueryClient()
  const canEdit = useCanEdit()
  const remove = useMutation({
    mutationFn: (value: string) => removeListed('blacklist', { kind, value }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: blacklistQuery.queryKey }),
  })
  if (items.length === 0) return <p role="status" className="table-empty">No {kind}s confirmed yet.</p>
  return <div className="table-scroll" tabIndex={0} role="region" aria-label={`Blacklisted ${kind}s`}>
    <table>
      <thead><tr>
        <th scope="col">{kind === 'number' ? 'Number' : 'Network'}</th>
        <th scope="col">Reason</th><th scope="col">Added</th>
        {canEdit ? <th scope="col"><span className="sr-only">Remove</span></th> : null}
      </tr></thead>
      <tbody>{items.map((entry) => <tr key={(entry.number ?? entry.network) + entry.added_at}>
        <td><code>{entry.number ?? entry.network}</code></td>
        <td>{entry.reason || '—'}</td>
        <td><time dateTime={entry.added_at}>{utc(entry.added_at)}</time></td>
        {canEdit ? <td><button type="button" className="icon-button" disabled={remove.isPending}
          aria-label={`Remove ${entry.number ?? entry.network}`}
          onClick={() => {
            const value = entry.number ?? entry.network ?? ''
            if (window.confirm(`Remove ${value} from the blacklist?`)) remove.mutate(value)
          }}><Trash2 size={17} aria-hidden="true" /></button></td> : null}
      </tr>)}</tbody>
    </table>
    {remove.error ? <p className="rule-error" role="alert">{remove.error.message}</p> : null}
  </div>
}

const blacklistDisplayLimit = 20

function latestFirst(items: BlacklistEntry[]) {
  return [...items].sort((a, b) => b.added_at.localeCompare(a.added_at)).slice(0, blacklistDisplayLimit)
}

function BlacklistPanel() {
  const result = useQuery(blacklistQuery)
  return <section className="panel table-panel" aria-labelledby="blacklist-heading">
    <div className="section-heading">
      <div><h2 id="blacklist-heading">Blacklist</h2>
        <p>Numbers and networks confirmed as fraud through the review endpoints.</p></div>
    </div>
    {result.data ? <>
      <RefreshError error={result.error} />
      <h3>Numbers</h3>
      <BlacklistTable items={latestFirst(result.data.numbers)} kind="number" />
      {result.data.numbers.length > blacklistDisplayLimit
        ? <p className="muted">Showing the {blacklistDisplayLimit} most recent of {result.data.numbers.length}.</p> : null}
      <h3>Networks</h3>
      <BlacklistTable items={latestFirst(result.data.networks)} kind="network" />
      {result.data.networks.length > blacklistDisplayLimit
        ? <p className="muted">Showing the {blacklistDisplayLimit} most recent of {result.data.networks.length}.</p> : null}
      <p className="muted">Plus {result.data.feed_network_count} network(s) loaded from third-party sources (not listed individually).</p>
    </> : <QueryMessage loading={result.isPending} error={result.error} retry={() => void result.refetch()} />}
  </section>
}

export function TelemetryScreen() {
  const result = useQuery(telemetryQuery)
  const items = result.data ?? []
  return <>
    <div className="page-heading">
      <div><h1>Telemetry</h1><p>Call checks reported by call_telemetry_backend from Asterisk.</p></div>
      <div className="page-actions">
        <RefreshButton busy={result.isFetching} onClick={() => void result.refetch()} />
      </div>
    </div>
    <section className="panel table-panel" aria-label="Telemetry events">
      {result.data ? <>
        <RefreshError error={result.error} />
        <TelemetryTable items={items} />
      </> : <QueryMessage loading={result.isPending} error={result.error} retry={() => void result.refetch()} />}
    </section>
    <BlacklistPanel />
  </>
}
