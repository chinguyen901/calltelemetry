import { useEffect, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDown, Download, RefreshCw, Trash2 } from 'lucide-react'
import {
  addAllowed, allowlistQuery, backendConfigQuery, blacklistQuery, changeFeed, DashboardAPIError, feedPreviewURL, feedsQuery, removeListed,
  type Feed, type FeedAction, type ListedPattern,
} from './api'
import { useCanEdit } from './account'
import { QueryMessage, RefreshError, utc } from './components'

const count = new Intl.NumberFormat('en-US')

function MutationError({ error }: { error: Error | null }) {
  if (!error) return null
  return <p className="rule-error" role="alert">
    {error instanceof DashboardAPIError ? error.message : 'The request failed.'}
  </p>
}

export function FeedsPanel() {
  const queryClient = useQueryClient()
  const feeds = useQuery(feedsQuery)
  // An import finishes in the background, after its request has returned, so
  // the views that count feed networks refresh when the feed itself changes.
  const imports = feeds.data?.map((feed) => feed.imported?.imported_at ?? '').join()
  useEffect(() => {
    if (imports === undefined) return
    void queryClient.invalidateQueries({ queryKey: backendConfigQuery.queryKey })
    void queryClient.invalidateQueries({ queryKey: blacklistQuery.queryKey })
  }, [imports, queryClient])
  return <section className="panel table-panel" aria-labelledby="feeds-heading">
    <div className="section-heading">
      <div><h2 id="feeds-heading">Third-party blacklists</h2>
        <p>Download a source, review what it would change, then import it. Nothing affects calls before the import.</p></div>
    </div>
    {feeds.data
      ? <>
        <RefreshError error={feeds.error} />
        <ul className="feed-list">{feeds.data.map((feed) => <FeedItem feed={feed} key={feed.id} />)}</ul>
      </>
      : <QueryMessage loading={feeds.isPending} error={feeds.error} retry={() => void feeds.refetch()} />}
  </section>
}

function FeedItem({ feed }: { feed: Feed }) {
  const queryClient = useQueryClient()
  const canEdit = useCanEdit()
  const [autoRefresh, setAutoRefresh] = useState(true)
  const change = useMutation({
    mutationFn: (action: FeedAction) => changeFeed(feed.id, action),
    onSettled: () => queryClient.invalidateQueries({ queryKey: feedsQuery.queryKey }),
  })
  const busy = change.isPending || feed.job !== ''
  const { imported, preview } = feed
  const expired = imported !== null && new Date(imported.expires_at) <= new Date()
  return <li>
    <div className="feed-header">
      <h3>{feed.name}</h3>
      <span className={`badge ${imported && !expired ? 'allow' : 'neutral'}`}>
        {imported ? expired ? 'Expired' : 'In use' : 'Not imported'}
      </span>
      <span className="badge neutral">+{feed.points} points</span>
      {canEdit ? <div className="feed-actions">
        <button type="button" className="button" disabled={busy} aria-busy={busy}
          onClick={() => change.mutate({ type: 'preview' })}>
          <RefreshCw size={16} aria-hidden="true" />
          {feed.job === 'downloading' ? 'Downloading…' : feed.job === 'importing' ? 'Importing…' : 'Download'}
        </button>
        {imported ? <button type="button" className="icon-button" disabled={busy} aria-label={`Remove ${feed.name}`}
          onClick={() => {
            if (window.confirm(`Remove ${feed.name}? Its ${count.format(imported.entries)} networks stop affecting calls.`)) {
              change.mutate({ type: 'remove' })
            }
          }}>
          <Trash2 size={17} aria-hidden="true" />
        </button> : null}
      </div> : null}
    </div>
    <p>{feed.description}</p>
    <p className="muted">
      {feed.terms}{' '}
      {feed.commercial_use === 'allowed' ? null : <strong>Confirm commercial use with the publisher. </strong>}
      <a href={feed.homepage} target="_blank" rel="noreferrer">Source</a>
    </p>
    {imported ? <div className="feed-state">
      <span>{count.format(imported.entries)} networks, updated {utc(imported.imported_at)}, {expired ? 'expired' : 'expires'} {utc(imported.expires_at)}</span>
      <label className="enable-rule">
        <input type="checkbox" checked={imported.auto_refresh} disabled={busy || !canEdit}
          onChange={(event) => change.mutate({ type: 'auto-refresh', enabled: event.currentTarget.checked })} />
        Update automatically
      </label>
    </div> : null}
    {feed.error ? <p className="rule-error" role="alert">{feed.error}</p> : null}
    <MutationError error={change.error} />
    {preview ? <div className="feed-preview" role="group" aria-label={`Preview of ${feed.name}`}>
      <p><strong>{count.format(preview.accepted)} networks ready to import</strong>{' '}
        ({count.format(preview.added)} new, {count.format(preview.removed)} no longer listed, {count.format(preview.rejected)} rejected)</p>
      {preview.warning ? <p className="rule-error" role="alert">{preview.warning}</p> : null}
      <p className="muted">For example: {preview.sample.map((network) => <code key={network}>{network}</code>)}</p>
      {preview.rejected_sample.length > 0 ? <details>
        <summary>Rejected rows</summary>
        <ul>{preview.rejected_sample.map((row) => <li key={row}>{row}</li>)}</ul>
      </details> : null}
      <div className="feed-state">
        {canEdit ? <button type="button" className="button primary" disabled={busy}
          onClick={() => change.mutate({ type: 'import', previewID: preview.id, autoRefresh })}>
          {feed.job === 'importing' ? 'Importing…' : 'Import'}
        </button> : null}
        <a className="button" href={feedPreviewURL(feed.id, preview.id)} download={`${feed.id}.csv`}>
          <Download size={16} aria-hidden="true" /> CSV
        </a>
        {canEdit ? <label className="enable-rule">
          <input type="checkbox" checked={autoRefresh} onChange={(event) => setAutoRefresh(event.currentTarget.checked)} />
          Update automatically afterwards
        </label> : null}
      </div>
    </div> : null}
  </li>
}

export function AllowlistPanel() {
  const queryClient = useQueryClient()
  const allowlist = useQuery(allowlistQuery)
  const canEdit = useCanEdit()
  const [kind, setKind] = useState<ListedPattern['kind']>('network')
  const refresh = () => queryClient.invalidateQueries({ queryKey: allowlistQuery.queryKey })
  const add = useMutation({ mutationFn: addAllowed, onSuccess: refresh })
  const remove = useMutation({ mutationFn: (entry: ListedPattern) => removeListed('allowlist', entry), onSettled: refresh })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    add.mutate({ kind, value: String(data.get('value')).trim(), reason: String(data.get('reason')).trim() }, {
      onSuccess: () => form.reset(),
    })
  }

  const entries = allowlist.data ? [
    ...allowlist.data.networks.map((entry) => ({ ...entry, kind: 'network' as const, value: entry.network ?? '' })),
    ...allowlist.data.numbers.map((entry) => ({ ...entry, kind: 'number' as const, value: entry.number ?? '' })),
  ].sort((a, b) => b.added_at.localeCompare(a.added_at)) : []

  return <section className="panel table-panel" aria-labelledby="allowlist-heading">
    <div className="section-heading">
      <div><h2 id="allowlist-heading">Allowlist</h2>
        <p>Carrier networks and company numbers that skip the blacklist check. Every other check still runs, because a caller number can be spoofed.</p></div>
    </div>
    {canEdit ? <form className="allow-form" onSubmit={submit}>
      <label className="rule-field">Type
        <span className="select-wrap"><select value={kind} onChange={(event) => setKind(event.currentTarget.value as ListedPattern['kind'])}>
          <option value="network">Network</option><option value="number">Number</option>
        </select><ChevronDown size={16} aria-hidden="true" /></span>
      </label>
      <label className="rule-field">{kind === 'network' ? 'CIDR' : 'Phone number'}
        <input name="value" required maxLength={64} autoComplete="off" placeholder={kind === 'network' ? '203.0.113.0/24' : '+84987654321'} />
      </label>
      <label className="rule-field">Reason<input name="reason" required maxLength={200} autoComplete="off" /></label>
      <button type="submit" className="button primary" disabled={add.isPending}>{add.isPending ? 'Adding…' : 'Add'}</button>
    </form> : null}
    <MutationError error={add.error ?? remove.error} />
    {allowlist.data ? <>
      <RefreshError error={allowlist.error} />
      {entries.length === 0 ? <p role="status" className="table-empty">Nothing is allowlisted yet.</p>
        : <div className="table-scroll" tabIndex={0} role="region" aria-label="Allowlisted entries">
          <table>
            <thead><tr><th scope="col">Entry</th><th scope="col">Reason</th><th scope="col">Added</th>
              {canEdit ? <th scope="col"><span className="sr-only">Remove</span></th> : null}</tr></thead>
            <tbody>{entries.map((entry) => <tr key={entry.kind + entry.value}>
              <td><code>{entry.value}</code></td><td>{entry.reason || '—'}</td>
              <td><time dateTime={entry.added_at}>{utc(entry.added_at)}</time></td>
              {canEdit ? <td><button type="button" className="icon-button" aria-label={`Remove ${entry.value}`} disabled={remove.isPending}
                onClick={() => remove.mutate(entry)}><Trash2 size={17} aria-hidden="true" /></button></td> : null}
            </tr>)}</tbody>
          </table>
        </div>}
    </> : <QueryMessage loading={allowlist.isPending} error={allowlist.error} retry={() => void allowlist.refetch()} />}
  </section>
}
