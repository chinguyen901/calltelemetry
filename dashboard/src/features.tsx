import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AudioLines, ChevronDown, Clock, Fingerprint, IdCard, PhoneOff, Plus, Route, ShieldCheck, Upload, X, Zap,
} from 'lucide-react'
import {
  backendConfigQuery, backendQuery, blacklistQuery, callRulesQuery, checkModesQuery, DashboardAPIError, featuresQuery, importBlacklist,
  saveCallRule, testCallRules,
  type BackendConfig, type BlacklistImportEntry, type BlacklistImportResult, type CallRule, type RuleSpec,
  type TrunkFeatures,
} from './api'
import { QueryMessage, RefreshError } from './components'
import { useCanEdit } from './account'
import { AllowlistPanel, FeedsPanel } from './lists'
import { CheckModesPanel, ModeBadge, summarizeModes } from './modes'
import './features.css'

const kinds = { number: 'Caller number', domain: 'SIP domain' } as const
const triggers = { score: 'Add reputation score', verify: 'Require verification' } as const
const defaultRule: RuleSpec = { kind: 'number', pattern: '', trigger: 'score', enabled: true }

function featureStatus(enabled: boolean, required: boolean) {
  if (required) return 'Required'
  return enabled ? 'Enabled' : 'Disabled'
}

export function FeaturesScreen({ selectedTrunk, onTrunkChange }: {
  selectedTrunk?: string; onTrunkChange: (value: string) => void
}) {
  // This dashboard build is shared by 2 backends. The Asterisk demo's
  // call_telemetry_backend has no trunk/rule-engine concept — just a fixed
  // set of checks with configured thresholds — so it gets its own read-only
  // view instead of the SBC pipeline's per-trunk rule editor below.
  const status = useQuery(backendQuery)
  if (status.data?.mode === 'telemetry') return <TelemetryFeaturesScreen />
  return <TrunkFeaturesScreen selectedTrunk={selectedTrunk} onTrunkChange={onTrunkChange} />
}

function TelemetryFeaturesScreen() {
  const config = useQuery(backendConfigQuery)
  const canEdit = useCanEdit()
  return <>
    <div className="page-heading">
      <div><h1>Features &amp; rules</h1><p>The checks call_telemetry_backend runs on every call, and their configured thresholds.</p></div>
    </div>
    {config.data
      ? <TelemetryConfigPanel data={config.data} />
      : <section className="panel summary-placeholder">
        <RefreshError error={config.error} />
        <QueryMessage loading={config.isPending} error={config.error} retry={() => void config.refetch()} />
      </section>}
    <CheckModesPanel />
    <FeedsPanel />
    {canEdit ? <BlacklistImportPanel /> : null}
    <AllowlistPanel />
  </>
}

// parseCSVRows splits a CSV file's text into rows of trimmed cells, honoring
// double-quoted fields (so a "reason" column can contain a literal comma).
function parseCSVRows(text: string): string[][] {
  const rows: string[][] = []
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue
    const cells: string[] = []
    let current = ''
    let inQuotes = false
    for (let i = 0; i < line.length; i++) {
      const char = line[i]
      if (inQuotes) {
        if (char === '"') {
          if (line[i + 1] === '"') { current += '"'; i += 1 } else inQuotes = false
        } else current += char
      } else if (char === '"') inQuotes = true
      else if (char === ',') { cells.push(current); current = '' }
      else current += char
    }
    cells.push(current)
    rows.push(cells.map((cell) => cell.trim()))
  }
  return rows
}

// parseImportFile turns an uploaded CSV ("type,pattern,reason" header +
// rows) or JSON ({ numbers: [...], networks: [...] }) file into the shape
// importBlacklist sends to the backend.
function parseImportFile(filename: string, text: string): { numbers: BlacklistImportEntry[]; networks: BlacklistImportEntry[] } {
  if (filename.toLowerCase().endsWith('.json')) {
    const parsed = JSON.parse(text) as { numbers?: BlacklistImportEntry[]; networks?: BlacklistImportEntry[] }
    return { numbers: parsed.numbers ?? [], networks: parsed.networks ?? [] }
  }
  const numbers: BlacklistImportEntry[] = []
  const networks: BlacklistImportEntry[] = []
  const [header = [], ...rows] = parseCSVRows(text)
  // A feed preview's CSV has other columns, and importing it here would turn
  // third-party listings into confirmed fraud.
  if (header[0]?.replace(/^\uFEFF/, '').toLowerCase() !== 'type') throw new Error('unexpected header')
  for (const [type, pattern, reason] of rows) {
    if (!pattern) continue
    const entry: BlacklistImportEntry = reason ? { pattern, reason } : { pattern }
    if (type?.toLowerCase() === 'network') networks.push(entry)
    else numbers.push(entry)
  }
  return { numbers, networks }
}

function BlacklistImportPanel() {
  const queryClient = useQueryClient()
  const inputRef = useRef<HTMLInputElement>(null)
  const [parseError, setParseError] = useState<string | null>(null)
  const [result, setResult] = useState<BlacklistImportResult | null>(null)
  const mutation = useMutation({
    mutationFn: ({ numbers, networks }: { numbers: BlacklistImportEntry[]; networks: BlacklistImportEntry[] }) =>
      importBlacklist(numbers, networks),
    onSuccess: (data) => {
      setResult(data)
      void queryClient.invalidateQueries({ queryKey: blacklistQuery.queryKey })
    },
  })

  async function handleFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0]
    event.currentTarget.value = ''
    if (!file) return
    setParseError(null)
    setResult(null)
    try {
      const { numbers, networks } = parseImportFile(file.name, await file.text())
      if (numbers.length === 0 && networks.length === 0) {
        setParseError('No number or network rows found in that file.')
        return
      }
      mutation.mutate({ numbers, networks })
    } catch {
      setParseError('Could not read that file. Check it is JSON, or CSV with the header type,pattern,reason.')
    }
  }

  return <section className="panel table-panel" aria-labelledby="import-blacklist">
    <div className="section-heading">
      <div><h2 id="import-blacklist">Import blacklist</h2>
        <p>Bulk-add confirmed-fraud numbers/networks from a file — merges into the existing list, nothing is removed.</p></div>
    </div>
    <p className="muted">
      CSV: header row <code>type,pattern,reason</code>, where <code>type</code> is <code>number</code> or{' '}
      <code>network</code>. JSON: <code>{'{"numbers":[{"pattern":"...","reason":"..."}],"networks":[...]}'}</code>.{' '}
      Another service (e.g. ScamGuard) can push the same JSON shape directly to{' '}
      <code>POST /v1/blacklist/import</code> on this backend, on the trusted local network — no separate API key, same
      trust boundary as the existing hậu kiểm endpoints.
    </p>
    <button type="button" className="button" disabled={mutation.isPending} aria-busy={mutation.isPending}
      onClick={() => inputRef.current?.click()}>
      <Upload size={16} aria-hidden="true" /> {mutation.isPending ? 'Importing…' : 'Choose file'}
    </button>
    <input ref={inputRef} type="file" accept=".csv,.json" className="sr-only" tabIndex={-1} aria-hidden="true"
      onChange={(event) => void handleFile(event)} />
    {parseError ? <p className="rule-error" role="alert">{parseError}</p> : null}
    {mutation.error ? <p className="rule-error" role="alert">
      {mutation.error instanceof DashboardAPIError ? mutation.error.message : 'Import failed.'}
    </p> : null}
    {result ? <p role="status" className="muted">
      Added {result.numbers_added} number(s), {result.networks_added} network(s).
      {result.errors.length > 0 ? ` Skipped ${result.errors.length} row(s): ${result.errors.join('; ')}` : ''}
    </p> : null}
  </section>
}

function TelemetryConfigPanel({ data }: { data: BackendConfig }) {
  const modes = useQuery(checkModesQuery)
  const features = [
    {
      name: 'Number & network blacklist', icon: ShieldCheck, checks: ['number_blacklist', 'ip_blacklist'],
      detail: data.blacklist_feed_network_count > 0
        ? `${data.blacklist_feed_network_count} network(s) loaded from third-party sources, plus confirmed entries added by hand.`
        : 'Confirmed entries only. No third-party source is imported.',
    },
    {
      name: 'STIR/SHAKEN verstat & attestation', icon: Fingerprint, checks: ['verstat', 'attestation'],
      detail: 'Reads verstat from a dedicated header or a From/P-Asserted-Identity parameter, plus P-Attestation-Indicator (A/B/C) — string reads, not cryptographic verification.',
    },
    {
      name: 'Call rate', icon: AudioLines, checks: ['call_rate'],
      detail: `Flags more than ${data.rate_limit.caller_limit} calls from the same number, or ${data.rate_limit.ip_limit} from the same source IP, within ${data.rate_limit.window_seconds}s.`,
    },
    {
      name: 'Device instance (+sip.instance)', icon: Fingerprint, checks: ['device_instance'],
      detail: `Flags one device placing calls as more than ${data.instance_fraud.distinct_caller_limit} distinct numbers within ${data.instance_fraud.window_seconds}s.`,
    },
    {
      name: 'Call duration', icon: Clock, checks: ['duration'],
      detail: data.duration.max_seconds > 0
        ? `Flags calls shorter than ${data.duration.min_seconds}s or longer than ${data.duration.max_seconds}s.`
        : `Flags calls shorter than ${data.duration.min_seconds}s (no upper bound configured).`,
    },
    {
      name: 'User-Agent', icon: PhoneOff, checks: ['user_agent'],
      detail: `${data.user_agent_pattern_count} suspicious patterns configured (default scanner signatures plus any added).`,
    },
    {
      name: 'Via headers', icon: Route, checks: ['via'],
      detail: `Flags malformed hops, more than ${data.via?.max_hops ?? 5} hops, a newest hop naming another public IP than the sender, and any hop on the blacklist. Via is written by upstream proxies, so these weigh less than the sender's own IP.`,
    },
  ] as const
  const checks = data.checks
  return <>
    <section className="panel features-panel" aria-labelledby="supported-features">
      <div className="section-heading"><h2 id="supported-features">Checks this backend runs</h2></div>
      {checks ? <p className="muted">The {checks.names.length} start-of-call checks that are not off run at the same time, each limited to {checks.timeout_ms} ms{checks.timeouts_ms && Object.keys(checks.timeouts_ms).length
        ? ` (${Object.entries(checks.timeouts_ms).map(([name, ms]) => `${name} ${ms} ms`).join(', ')})` : ''}; the decision is made within {checks.budget_ms} ms. A check that runs out of time is shown as <code>timeout</code> and scores nothing.</p> : null}
      <ul className="feature-grid">
        {features.map(({ name, icon: Icon, checks: names, detail }) => {
          const mode = summarizeModes(modes.data?.checks, names)
          return <li key={name}>
          <div className="feature-summary">
            <span className="metric-icon volume"><Icon size={21} aria-hidden="true" /></span>
            <h3>{name}</h3>
            {mode ? <ModeBadge mode={mode} /> : null}
          </div>
          <p>{detail}</p>
        </li>
        })}
      </ul>
    </section>
    <section className="panel table-panel" aria-labelledby="scoring-thresholds">
      <div className="section-heading">
        <div><h2 id="scoring-thresholds">Scoring</h2><p>Every finding of an enforced check adds points; the total decides the proposed action.</p></div>
      </div>
      <div className="table-scroll" role="region" aria-label="Scoring thresholds">
        <table>
          <thead><tr><th scope="col">Decision</th><th scope="col">Score</th></tr></thead>
          <tbody>
            <tr><td><span className="badge allow"><span className="dot allow" />allow</span></td><td>below {data.scoring.verify_at}</td></tr>
            <tr><td><span className="badge verify"><span className="dot verify" />verify</span></td><td>{data.scoring.verify_at} – {data.scoring.warning_at - 1}</td></tr>
            <tr><td><span className="badge warning"><span className="dot warning" />warning</span></td><td>{data.scoring.warning_at} and above</td></tr>
          </tbody>
        </table>
      </div>
      <p className="muted">Per-finding point values are fixed in code (internal/telemetrybackend/event.go) — only these 2 thresholds are configurable.</p>
    </section>
  </>
}

function TrunkFeaturesScreen({ selectedTrunk, onTrunkChange }: {
  selectedTrunk?: string; onTrunkChange: (value: string) => void
}) {
  const settings = useQuery(featuresQuery)
  const roleCanEdit = useCanEdit()
  const trunks = settings.data?.trunks
  const trunk = trunks?.find(({ id }) => id === selectedTrunk) ?? trunks?.[0]
  return <>
    <div className="page-heading feature-page-heading">
      <div><h1>Features &amp; rules</h1><p>See what each trunk runs and configure what a number or domain match triggers.</p></div>
      {trunk ? <label className="select-wrap trunk-picker">
        <span className="sr-only">Trunk</span>
        <select value={trunk.id} onChange={(event) => onTrunkChange(event.currentTarget.value)}>
          {trunks?.map(({ id }) => <option value={id} key={id}>{id}</option>)}
        </select>
        <ChevronDown size={17} aria-hidden="true" />
      </label> : null}
    </div>
    {settings.data
      ? <>
        <RefreshError error={settings.error} />
        {trunk
          ? <TrunkConfiguration key={trunk.id} trunk={trunk} canEdit={settings.data.can_edit && roleCanEdit} />
          : <p className="panel table-empty" role="status">No trunks are configured for this tenant.</p>}
      </>
      : <section className="panel summary-placeholder">
        <QueryMessage loading={settings.isPending} error={settings.error} retry={() => void settings.refetch()} />
      </section>}
  </>
}

function SupportedFeatures({ trunk }: { trunk: TrunkFeatures }) {
  const features = [
    { name: 'Peer authorization', icon: ShieldCheck, status: 'Required', detail: trunk.reject_unauthorized
      ? 'Proposes rejection when the observed SIP peer is unauthorized.'
      : 'Flags unauthorized SIP peers for verification.' },
    { name: 'Reputation', icon: AudioLines, status: 'Required',
      detail: `Scores risk signals. This trunk’s verification threshold is ${trunk.verify_at} out of 100.` },
    { name: 'Velocity', icon: Zap, status: featureStatus(trunk.velocity_enabled, trunk.velocity_required),
      detail: 'Checks recent calling rates for the caller and SIP peer.' },
    { name: 'Identity verification', icon: IdCard, status: featureStatus(trunk.identity_enabled, trunk.identity_required),
      detail: 'Uses caller identity evidence from a trusted SBC.' },
  ]
  return <section className="panel features-panel" aria-labelledby="supported-features">
    <div className="section-heading"><h2 id="supported-features">Supported features</h2></div>
    <ul className="feature-grid">
      {features.map(({ name, icon: Icon, status, detail }) => <li key={name}>
        <div className="feature-summary">
          <span className="metric-icon volume"><Icon size={21} aria-hidden="true" /></span>
          <h3>{name}</h3>
          <span className={`badge ${status === 'Required' ? 'required' : status === 'Enabled' ? 'allow' : 'neutral'}`}>{status}</span>
        </div>
        <p>{detail}</p>
      </li>)}
    </ul>
  </section>
}

function TrunkConfiguration({ trunk, canEdit }: { trunk: TrunkFeatures; canEdit: boolean }) {
  const rules = useQuery(callRulesQuery(trunk.id))
  const [editing, setEditing] = useState<{ rule?: CallRule } | null>(null)
  const [notice, setNotice] = useState('')
  const ruleVersion = rules.data?.map(({ id, revision }) => `${id}:${revision}`).join(',')
  return <>
    <SupportedFeatures trunk={trunk} />
    <section className="panel table-panel rules-panel" aria-labelledby="call-rules">
      <div className="section-heading">
        <div><h2 id="call-rules">Call rules</h2><p>Apply number and SIP domain matches to {trunk.id}.</p></div>
        {canEdit ? <button type="button" className="button primary" onClick={() => { setNotice(''); setEditing({}) }}>
          <Plus size={17} aria-hidden="true" /> Add rule
        </button> : null}
      </div>
      {canEdit ? null : <p className="rule-access">Read-only access. Changes need an operator account and a database login with the rule editor role.</p>}
      {notice ? <p className="rule-notice" role="status">{notice}</p> : null}
      {rules.data ? <>
        <RefreshError error={rules.error} />
        <div className="table-scroll rules-table-wrap" role="region" aria-label="Call rules table">
          <table className="rules-table">
            <thead><tr>
              <th scope="col">Match on</th><th scope="col">Pattern</th><th scope="col">Trigger</th><th scope="col">Status</th>
              {canEdit ? <th scope="col">Actions</th> : null}
            </tr></thead>
            <tbody>{rules.data.map((rule) => <tr key={rule.id}>
              <td>{kinds[rule.kind]}</td><td><code>{rule.pattern}</code></td><td>{triggers[rule.trigger]}</td>
              <td><span className={`badge ${rule.enabled ? 'allow' : 'neutral'}`}>{rule.enabled ? 'Enabled' : 'Disabled'}</span></td>
              {canEdit ? <td><button type="button" className="text-button" aria-label={`Edit ${rule.pattern}`}
                onClick={() => { setNotice(''); setEditing({ rule }) }}>Edit</button></td> : null}
            </tr>)}</tbody>
          </table>
        </div>
        {rules.data.length === 0 ? <p className="table-empty" role="status">No call rules for this trunk.</p> : null}
      </> : <QueryMessage loading={rules.isPending} error={rules.error} retry={() => void rules.refetch()} />}
    </section>
    <TestMatch trunk={trunk.id} ruleVersion={ruleVersion} />
    {editing ? <RuleEditor trunk={trunk.id} rule={editing.rule} onClose={() => setEditing(null)}
      onSave={() => setNotice(editing.rule ? 'Rule updated.' : 'Rule added.')} /> : null}
  </>
}

function RuleEditor({ trunk, rule, onClose, onSave }: {
  trunk: string; rule?: CallRule; onClose: () => void; onSave: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const client = useQueryClient()
  const [draft, setDraft] = useState<RuleSpec>(() => rule ? {
    kind: rule.kind, pattern: rule.pattern, trigger: rule.trigger, enabled: rule.enabled,
  } : defaultRule)
  const query = callRulesQuery(trunk)
  const save = useMutation({
    mutationFn: (specification: RuleSpec) => saveCallRule(trunk, specification, rule),
    onSuccess: async (record) => {
      await client.cancelQueries({ queryKey: query.queryKey })
      client.setQueryData(query.queryKey, (current) => {
        if (!current) return current
        return current.some(({ id }) => id === record.id)
          ? current.map((entry) => entry.id === record.id ? record : entry)
          : [...current, record]
      })
      void client.invalidateQueries({ queryKey: query.queryKey })
      onSave()
      dialog.current?.close()
    },
    onError: (error) => {
      if (error instanceof DashboardAPIError && error.status === 409) {
        void client.invalidateQueries({ queryKey: query.queryKey })
      }
    },
  })
  useEffect(() => {
    if (dialog.current && !dialog.current.open) dialog.current.showModal()
  }, [])

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!save.isPending) save.mutate(draft)
  }
  return <dialog ref={dialog} className="rule-dialog panel" aria-labelledby="rule-editor-title" onClose={onClose}
    onCancel={(event) => { if (save.isPending) event.preventDefault() }}>
    <div className="detail-header">
      <div><h2 id="rule-editor-title">{rule ? 'Edit rule' : 'Add call rule'}</h2><p className="muted">{trunk}</p></div>
      <button type="button" className="icon-button" aria-label="Close rule editor" disabled={save.isPending}
        onClick={() => dialog.current?.close()}><X size={20} aria-hidden="true" /></button>
    </div>
    <form className="rule-editor-form" onSubmit={submit}>
      <fieldset disabled={save.isPending}>
        <div className="rule-field-row">
          <label className="rule-field">
            <span>Match on</span>
            <span className="select-wrap">
              <select value={draft.kind} onChange={(event) => setDraft({ ...draft, kind: event.target.value as RuleSpec['kind'] })}>
                <option value="number">Caller number</option><option value="domain">SIP domain</option>
              </select>
              <ChevronDown size={16} aria-hidden="true" />
            </span>
          </label>
          <label className="rule-field">
            <span>Trigger</span>
            <span className="select-wrap">
              <select value={draft.trigger} onChange={(event) => setDraft({ ...draft, trigger: event.target.value as RuleSpec['trigger'] })}>
                <option value="score">{triggers.score}</option><option value="verify">{triggers.verify}</option>
              </select>
              <ChevronDown size={16} aria-hidden="true" />
            </span>
          </label>
        </div>
        <label className="rule-field">
          <span>Pattern</span>
          <input type="text" required spellCheck={false} maxLength={255} value={draft.pattern} autoComplete="off"
            placeholder={draft.kind === 'number' ? '+1202555*' : '*.example.net'} aria-describedby="pattern-help"
            onChange={(event) => setDraft({ ...draft, pattern: event.target.value })} />
        </label>
        <p id="pattern-help" className="rule-help">{draft.kind === 'number'
          ? 'Use an international number or a prefix followed by *, such as +1202555*. Match uses the claimed caller number.'
          : 'Use an exact hostname or *.example.net for subdomains. The wildcard excludes example.net itself.'}</p>
        <p className="rule-help">{draft.trigger === 'verify'
          ? 'Proposes verification even below the score threshold. The trunk’s unauthorized-peer rejection policy can still take precedence.'
          : `Contributes ${draft.kind === 'number' ? 20 : 15} points to reputation. The trunk’s policy still determines the proposed action.`}</p>
        <label className="enable-rule"><input type="checkbox" checked={draft.enabled}
          onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} /> Enable rule</label>
      </fieldset>
      {save.error ? <p className="rule-error" role="alert">{save.error.message}</p> : null}
      <div className="rule-editor-actions">
        <button type="button" className="button" disabled={save.isPending} onClick={() => dialog.current?.close()}>Cancel</button>
        <button type="submit" className="button primary" disabled={save.isPending} aria-busy={save.isPending}>
          {save.isPending ? 'Saving…' : 'Save rule'}
        </button>
      </div>
    </form>
  </dialog>
}

function TestMatch({ trunk, ruleVersion }: { trunk: string; ruleVersion?: string }) {
  const [number, setNumber] = useState('')
  const [domain, setDomain] = useState('')
  const test = useMutation({
    mutationFn: (input: { number: string; domain: string; version?: string }) => testCallRules(trunk, input.number, input.domain),
  })
  const result = test.variables?.version === ruleVersion && test.variables?.number === number &&
    test.variables?.domain === domain ? test.data : undefined
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!test.isPending) test.mutate({ number, domain, version: ruleVersion })
  }
  return <section className="panel test-panel" aria-labelledby="test-match">
    <div className="section-heading"><h2 id="test-match">Test a match</h2></div>
    <div className="test-layout">
      <form className="test-form" onSubmit={submit}>
        <label className="rule-field"><span>Caller number</span><input type="tel" maxLength={16} autoComplete="off"
          value={number} placeholder="+12025550123" onChange={(event) => { setNumber(event.target.value); test.reset() }} /></label>
        <label className="rule-field"><span>SIP domain</span><input type="text" spellCheck={false} maxLength={254} autoComplete="off"
          value={domain} placeholder="voice.example.net" onChange={(event) => { setDomain(event.target.value); test.reset() }} /></label>
        <button type="submit" className="button test-button" disabled={test.isPending} aria-busy={test.isPending}>
          {test.isPending ? 'Testing…' : 'Test match'}
        </button>
      </form>
      <div className="test-result" aria-live="polite" aria-atomic="true">
        <h3>Result</h3>
        {test.error ? <p className="rule-error">{test.error.message}</p>
          : result ? result.length === 0
            ? <p>No enabled rules match this input.</p>
            : <ul>{result.map((match) => <li key={match.id}>
              <code>{match.pattern}</code>
              <span>{triggers[match.trigger]}{match.trigger === 'score' ? ` (+${match.points})` : ''}</span>
            </li>)}</ul>
          : <p>{test.isPending ? 'Checking enabled rules…' : 'Enter a number or domain to check enabled rules.'}</p>}
      </div>
    </div>
  </section>
}
