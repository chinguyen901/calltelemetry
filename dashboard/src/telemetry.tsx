import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { createColumnHelper, flexRender, getCoreRowModel, useReactTable } from '@tanstack/react-table'
import { ChevronRight, X } from 'lucide-react'
import { telemetryQuery, type TelemetryEvent } from './api'
import { QueryMessage, RefreshButton, RefreshError, utc } from './components'

const toneByLevel: Record<string, string> = { low: 'allow', medium: 'verify', high: 'reject' }

function AlertBadge({ level }: { level: string }) {
  const tone = toneByLevel[level] ?? 'neutral'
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
    <div className="detail-summary"><AlertBadge level={row.alert_lvl} /></div>
    <h3>Details</h3>
    <pre className="telemetry-json">{JSON.stringify(row.details, null, 2)}</pre>
  </dialog>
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
  </>
}
