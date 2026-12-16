import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDown, Plus, X } from 'lucide-react'
import { useCanEdit } from './account'
import {
  backendConfigQuery, checkModes, rateRulesQuery, resetRateRules, saveRateRules, DashboardAPIError,
  type CheckMode, type RateRule, type RateRulesView,
} from './api'
import { QueryMessage, RefreshError } from './components'
import { ModeBadge } from './modes'

const fieldLabels: Record<string, [singular: string, plural: string]> = {
  caller: ['caller number', 'caller numbers'],
  called: ['called number', 'called numbers'],
  source_ip: ['source IP', 'source IPs'],
  sip_instance: ['device (+sip.instance)', 'devices'],
  user_agent: ['User-Agent', 'User-Agents'],
}

const singular = (field: string) => fieldLabels[field]?.[0] ?? field
const plural = (field: string) => fieldLabels[field]?.[1] ?? field

export function describeRule(rule: Pick<RateRule, 'dimension' | 'distinct'>) {
  return rule.distinct
    ? `Distinct ${plural(rule.distinct)} per ${singular(rule.dimension)}`
    : `Calls per ${singular(rule.dimension)}`
}

function limit(rule: RateRule) {
  return `More than ${rule.threshold} in ${rule.window_seconds} s`
}

const newRule: RateRule = {
  code: '', name: '', dimension: 'caller', distinct: '', window_seconds: 60, threshold: 10, points: 20, mode: 'enforce',
}

function errorText(error: Error | null) {
  if (!error) return null
  return <p className="rule-error" role="alert">
    {error instanceof DashboardAPIError ? error.message : 'The request failed.'}
  </p>
}

export function RateRulesPanel() {
  const client = useQueryClient()
  const result = useQuery(rateRulesQuery)
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<{ index?: number } | null>(null)
  const onSaved = (view: RateRulesView) => {
    client.setQueryData(rateRulesQuery.queryKey, view)
    void client.invalidateQueries({ queryKey: backendConfigQuery.queryKey })
  }
  const save = useMutation({ mutationFn: saveRateRules, onSuccess: onSaved })
  const reset = useMutation({ mutationFn: resetRateRules, onSuccess: onSaved })
  const view = result.data
  const replaceAt = (index: number, rule?: RateRule) => {
    if (!view) return []
    const rules = [...view.rules]
    if (rule) rules.splice(index, 1, rule)
    else rules.splice(index, 1)
    return rules
  }

  return <section className="panel table-panel rules-panel" aria-labelledby="rate-rules-heading">
    <div className="section-heading">
      <div><h2 id="rate-rules-heading">Call rate rules</h2>
        <p>Each rule counts calls, or distinct values, that share one field within a sliding window. A call that takes the
          count over the limit gets the rule’s points under its code. The rules run as the <strong>Call rate</strong> check.</p></div>
      {canEdit && view ? <button type="button" className="button primary" onClick={() => setEditing({})}>
        <Plus size={17} aria-hidden="true" /> Add rule
      </button> : null}
    </div>
    {view ? <>
      <RefreshError error={result.error} />
      <p className="rule-access" role="status">
        Counted {view.counter === 'redis' ? 'in Redis' : 'in the backend’s memory (counts restart with the backend)'}.{' '}
        {view.saved
          ? <>Edited on the dashboard; the configuration file’s {view.defaults.length} rules are not in use.{' '}
            {canEdit ? <button type="button" className="text-button" disabled={reset.isPending} onClick={() => {
              if (window.confirm('Replace these rules with the ones in the configuration file?')) reset.mutate()
            }}>Use the configuration’s rules</button> : null}</>
          : 'From the configuration file.'}
      </p>
      {errorText(save.error ?? reset.error)}
      <div className="table-scroll" role="region" aria-label="Call rate rules">
        <table className="wide-table">
          <thead><tr>
            <th scope="col">Rule</th><th scope="col">Counts</th><th scope="col">Limit</th><th scope="col">Points</th>
            <th scope="col">Mode</th>{canEdit ? <th scope="col">Actions</th> : null}
          </tr></thead>
          <tbody>{view.rules.map((rule, index) => <tr key={rule.code}>
            <td>{rule.name}<br /><code>{rule.code}</code></td>
            <td>{describeRule(rule)}</td>
            <td>{limit(rule)}</td>
            <td>{rule.points}</td>
            <td>{canEdit
              ? <span className="select-wrap"><select value={rule.mode} aria-label={`Mode of ${rule.code}`} disabled={save.isPending}
                onChange={(event) => save.mutate(replaceAt(index, { ...rule, mode: event.currentTarget.value as CheckMode }))}>
                {checkModes.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
              </select><ChevronDown size={16} aria-hidden="true" /></span>
              : <ModeBadge mode={rule.mode} />}</td>
            {canEdit ? <td><span className="account-actions">
              <button type="button" className="text-button" aria-label={`Edit ${rule.code}`} onClick={() => setEditing({ index })}>Edit</button>
              <button type="button" className="text-button" aria-label={`Delete ${rule.code}`} disabled={save.isPending} onClick={() => {
                if (window.confirm(`Delete ${rule.code}?`)) save.mutate(replaceAt(index))
              }}>Delete</button>
            </span></td> : null}
          </tr>)}</tbody>
        </table>
      </div>
      {view.rules.length === 0 ? <p className="table-empty" role="status">No call rate rules: the Call rate check counts nothing.</p> : null}
      {editing ? <RateRuleEditor view={view} index={editing.index} onClose={() => setEditing(null)} onSaved={onSaved} /> : null}
    </> : <QueryMessage loading={result.isPending} error={result.error} retry={() => void result.refetch()} />}
  </section>
}

function RateRuleEditor({ view, index, onClose, onSaved }: {
  view: RateRulesView; index?: number; onClose: () => void; onSaved: (view: RateRulesView) => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const existing = index === undefined ? undefined : view.rules[index]
  const [draft, setDraft] = useState<RateRule>(() => existing ? { ...existing, distinct: existing.distinct ?? '' } : newRule)
  const save = useMutation({
    mutationFn: (rule: RateRule) => {
      const rules = [...view.rules]
      if (index === undefined) rules.push(rule)
      else rules.splice(index, 1, rule)
      return saveRateRules(rules)
    },
    onSuccess: (result) => {
      onSaved(result)
      dialog.current?.close()
    },
  })
  useEffect(() => {
    if (dialog.current && !dialog.current.open) dialog.current.showModal()
  }, [])
  const set = (change: Partial<RateRule>) => setDraft({ ...draft, ...change })
  const number = (value: string) => Number.parseInt(value, 10) || 0

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (save.isPending) return
    const rule: RateRule = { ...draft, code: draft.code.trim().toUpperCase(), name: draft.name.trim() }
    if (!rule.distinct) delete rule.distinct
    save.mutate(rule)
  }
  const distinctOptions = view.distinct_fields.filter((field) => field !== draft.dimension)
  return <dialog ref={dialog} className="rule-dialog panel" aria-labelledby="rate-rule-title" onClose={onClose}
    onCancel={(event) => { if (save.isPending) event.preventDefault() }}>
    <div className="detail-header">
      <div><h2 id="rate-rule-title">{existing ? `Edit ${existing.code}` : 'Add call rate rule'}</h2></div>
      <button type="button" className="icon-button" aria-label="Close rule editor" disabled={save.isPending}
        onClick={() => dialog.current?.close()}><X size={20} aria-hidden="true" /></button>
    </div>
    <form className="rule-editor-form" onSubmit={submit}>
      <fieldset disabled={save.isPending}>
        <div className="rule-field-row">
          <label className="rule-field"><span>Name</span>
            <input value={draft.name} maxLength={80} autoComplete="off" placeholder={describeRule(draft)}
              onChange={(event) => set({ name: event.target.value })} /></label>
          <label className="rule-field"><span>Finding code</span>
            <input value={draft.code} required maxLength={48} pattern="[A-Za-z][A-Za-z0-9_]{2,47}" spellCheck={false} autoComplete="off"
              placeholder="CALLS_PER_CALLER" onChange={(event) => set({ code: event.target.value })} /></label>
        </div>
        <div className="rule-field-row">
          <label className="rule-field"><span>Group calls by</span>
            <span className="select-wrap"><select value={draft.dimension} onChange={(event) => {
              const dimension = event.target.value
              set({ dimension, distinct: draft.distinct === dimension ? '' : draft.distinct })
            }}>
              {view.dimensions.map((field) => <option key={field} value={field}>{singular(field)}</option>)}
            </select><ChevronDown size={16} aria-hidden="true" /></span></label>
          <label className="rule-field"><span>Count</span>
            <span className="select-wrap"><select value={draft.distinct ?? ''} onChange={(event) => set({ distinct: event.target.value })}>
              <option value="">Calls</option>
              {distinctOptions.map((field) => <option key={field} value={field}>Distinct {plural(field)}</option>)}
            </select><ChevronDown size={16} aria-hidden="true" /></span></label>
        </div>
        <div className="rule-field-row">
          <label className="rule-field"><span>Window (seconds)</span>
            <input type="number" required min={1} max={86400} value={draft.window_seconds}
              onChange={(event) => set({ window_seconds: number(event.target.value) })} /></label>
          <label className="rule-field"><span>Flag above</span>
            <input type="number" required min={1} max={1000000} value={draft.threshold}
              onChange={(event) => set({ threshold: number(event.target.value) })} /></label>
        </div>
        <div className="rule-field-row">
          <label className="rule-field"><span>Points</span>
            <input type="number" required min={0} max={100} value={draft.points}
              onChange={(event) => set({ points: number(event.target.value) })} /></label>
          <label className="rule-field"><span>Mode</span>
            <span className="select-wrap"><select value={draft.mode} onChange={(event) => set({ mode: event.target.value as CheckMode })}>
              {checkModes.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
            </select><ChevronDown size={16} aria-hidden="true" /></span></label>
        </div>
        <p className="rule-help">{describeRule(draft)}: flags a call when more than {draft.threshold} were seen in the
          last {draft.window_seconds} s, this call included, and adds {draft.points} points
          {draft.mode === 'monitor' ? ' to the monitor score only' : draft.mode === 'off' ? ' (the rule is off)' : ''}.</p>
      </fieldset>
      {errorText(save.error)}
      <div className="rule-editor-actions">
        <button type="button" className="button" disabled={save.isPending} onClick={() => dialog.current?.close()}>Cancel</button>
        <button type="submit" className="button primary" disabled={save.isPending} aria-busy={save.isPending}>
          {save.isPending ? 'Saving…' : 'Save rule'}
        </button>
      </div>
    </form>
  </dialog>
}
