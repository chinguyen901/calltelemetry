import { queryOptions } from '@tanstack/react-query'

export const ranges = [
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
] as const
export type Range = (typeof ranges)[number]['value']

export const decisions = [
  { value: 'allow', label: 'Allowed' },
  { value: 'verify', label: 'Needs verification' },
  { value: 'warning', label: 'Warning' },
] as const
export type Action = (typeof decisions)[number]['value']
export type Counts = Record<Action, number>
export type Bucket = Counts & { start: string }

export type Overview = {
  from: string
  to: string
  totals: Counts
  series: Bucket[]
}

export type Evaluation = {
  request_id: string
  // Only calls reported by call-telemetry-backend carry the numbers.
  caller?: string
  called?: string
  trunk: string
  recorded_at: string
  observed_at: string
  action: Action
  risk_score: number | null
  status: string
  policy_version: string
  duration_ms: number
  reason_codes: string[]
  checks: Record<string, string>
}

export type EvaluationSearch = {
  range: Range
  page: number
  action: Action | ''
  q: string
}

type EvaluationPage = { items: Evaluation[]; total: number; page: number; limit: number }
type ServiceState = 'sample' | 'ready' | 'unavailable' | 'not_configured' | ''
export type BackendStatus = {
  // 'telemetry' marks a dashboard-api paired with the Asterisk demo's
  // call-telemetry-backend rather than the SBC/trunk pipeline — Overview,
  // Evaluations, and this status page then reflect real captured calls.
  mode: 'demo' | 'live' | 'telemetry'
  tenant: string
  audit: ServiceState
  evaluator: ServiceState
  telemetry?: ServiceState
  cache?: ServiceState
  checked_at: string
}

export class DashboardAPIError extends Error {
  constructor(message: string, readonly status: number) {
    super(message)
  }
}

async function request<T>(path: string, options: RequestInit): Promise<T> {
  const response = await fetch(`/api/dashboard/${path}`, options)
  if (!response.ok) {
    const payload = await response.json().catch(() => null)
    throw new DashboardAPIError(payload?.message ?? `The dashboard API returned HTTP ${response.status}.`, response.status)
  }
  return response.json()
}

function read<T>(path: string, signal: AbortSignal) {
  return request<T>(path, { signal })
}

function send<T>(path: string, method: 'POST' | 'PUT' | 'DELETE', body: object) {
  return request<T>(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export const roles = [
  { value: 'viewer', label: 'Viewer' },
  { value: 'operator', label: 'Operator' },
  { value: 'admin', label: 'Admin' },
] as const
export type Role = (typeof roles)[number]['value']

export const sessionQuery = queryOptions({
  queryKey: ['session'],
  queryFn: ({ signal }) => read<{ login_required: boolean; username: string; role: Role | '' }>('session', signal),
})

export function signIn(credentials: { username: string; password: string }) {
  return send('session', 'POST', credentials)
}

export function signOut() {
  return send('session', 'DELETE', {})
}

export function changePassword(passwords: { current: string; new: string }) {
  return send('password', 'PUT', passwords)
}

export type Account = { username: string; role: Role; disabled: boolean; created_at: string }

export const accountsQuery = queryOptions({
  queryKey: ['accounts'],
  queryFn: ({ signal }) => read<Account[]>('accounts', signal),
})

export function createAccount(account: { username: string; password: string; role: Role }) {
  return send('accounts', 'POST', account)
}

export type AccountUpdate = { password?: string; role?: Role; disabled?: boolean }

export function updateAccount(username: string, change: AccountUpdate) {
  return send(`accounts/${encodeURIComponent(username)}`, 'PUT', change)
}

export const actionsQuery = queryOptions({
  queryKey: ['actions'],
  queryFn: ({ signal }) => read<{
    username: string; action: string; detail: string; status: number; occurred_at: string
  }[]>('actions', signal),
})

export function overviewQuery(range: Range) {
  return queryOptions({
    queryKey: ['overview', range],
    queryFn: ({ signal }) => read<Overview>(`overview?range=${range}`, signal),
  })
}

export function evaluationsQuery(search: EvaluationSearch, limit = 20) {
  const params = new URLSearchParams({
    range: search.range,
    page: String(search.page),
    limit: String(limit),
  })
  if (search.action) params.set('action', search.action)
  if (search.q) params.set('q', search.q)
  return queryOptions({
    queryKey: ['evaluations', search, limit],
    queryFn: ({ signal }) => read<EvaluationPage>(`evaluations?${params}`, signal),
  })
}

export const backendQuery = queryOptions({
  queryKey: ['backend'],
  queryFn: ({ signal }) => read<BackendStatus>('status', signal),
  refetchInterval: 30_000,
})

export type TrunkFeatures = {
  id: string
  verify_at: number
  reject_unauthorized: boolean
  velocity_enabled: boolean
  velocity_required: boolean
  identity_enabled: boolean
  identity_required: boolean
}

type FeatureSettings = {
  mode: 'demo' | 'live'
  tenant: string
  can_edit: boolean
  trunks: TrunkFeatures[]
}

export type RuleSpec = {
  kind: 'number' | 'domain'
  pattern: string
  trigger: 'score' | 'verify'
  enabled: boolean
}

export type CallRule = RuleSpec & { id: number; revision: number }
export type RuleMatch = CallRule & { points: number }

export const featuresQuery = queryOptions({
  queryKey: ['features'],
  queryFn: ({ signal }) => read<FeatureSettings>('features', signal),
})

export function callRulesQuery(trunk: string) {
  return queryOptions({
    queryKey: ['call-rules', trunk],
    queryFn: ({ signal }) => read<CallRule[]>(`rules?${new URLSearchParams({ trunk })}`, signal),
  })
}

export function saveCallRule(trunk: string, specification: RuleSpec, existing?: CallRule) {
  const body = { trunk, ...specification }
  return existing
    ? send<CallRule>(`rules/${existing.id}`, 'PUT', { ...body, revision: existing.revision })
    : send<CallRule>('rules', 'POST', body)
}

export function testCallRules(trunk: string, number: string, domain: string) {
  return send<RuleMatch[]>('rules/test', 'POST', { trunk, number, domain })
}

export const alertLevels = [
  { value: 'allow', label: 'Allow' },
  { value: 'verify', label: 'Verify' },
  { value: 'warning', label: 'Warning' },
] as const
export type AlertLevel = (typeof alertLevels)[number]['value']

export type TelemetryDetails = {
  call_id?: string
  trunk?: string
  checked_at?: string
  duration_seconds?: number
  raw?: { sip_headers?: Record<string, unknown> }
  normalized?: Record<string, unknown>
  analysis?: {
    checks?: Record<string, string>
    findings?: unknown[]
    reputation_score?: number
    decision?: string
    // Set when a monitored check found something: the result had every
    // monitored check been enforced.
    monitor_score?: number
    monitor_decision?: string
  }
}

export type TelemetryEvent = {
  received_at: string
  caller: string
  called: string
  alert_lvl: AlertLevel | string
  details: TelemetryDetails
}

export const telemetryQuery = queryOptions({
  queryKey: ['telemetry'],
  queryFn: ({ signal }) => read<TelemetryEvent[]>('telemetry?limit=20', signal),
  refetchInterval: 4_000,
})

export type BlacklistEntry = {
  number?: string
  network?: string
  source: string
  reason?: string
  added_at: string
}

export type BlacklistSnapshot = {
  numbers: BlacklistEntry[]
  networks: BlacklistEntry[]
  feed_network_count: number
}

export const blacklistQuery = queryOptions({
  queryKey: ['blacklist'],
  queryFn: ({ signal }) => read<BlacklistSnapshot>('blacklist', signal),
  // Confirmed entries only change through the review endpoints, not
  // on every call, so there's no need to poll this like telemetry does.
})

export type BlacklistImportEntry = { pattern: string; reason?: string }
export type BlacklistImportResult = { numbers_added: number; networks_added: number; errors: string[] }

export function importBlacklist(numbers: BlacklistImportEntry[], networks: BlacklistImportEntry[]) {
  return send<BlacklistImportResult>('blacklist/import', 'POST', { numbers, networks })
}

export type ListedPattern = { kind: 'number' | 'network'; value: string }

export const allowlistQuery = queryOptions({
  queryKey: ['allowlist'],
  queryFn: ({ signal }) => read<{ numbers: BlacklistEntry[]; networks: BlacklistEntry[] }>('allowlist', signal),
})

export function addAllowed({ kind, value, reason }: ListedPattern & { reason: string }) {
  return send('allowlist', 'POST', { [kind]: value, reason })
}

export function removeListed(list: 'allowlist' | 'blacklist', { kind, value }: ListedPattern) {
  return send(`${list}?${new URLSearchParams({ [kind]: value })}`, 'DELETE', {})
}

export type Feed = {
  id: string
  name: string
  description: string
  homepage: string
  terms: string
  commercial_use: 'allowed' | 'unconfirmed'
  points: number
  job: '' | 'downloading' | 'importing'
  error: string
  imported: { auto_refresh: boolean; imported_at: string; expires_at: string; entries: number } | null
  preview: {
    id: string
    accepted: number
    rejected: number
    added: number
    removed: number
    sample: string[]
    rejected_sample: string[]
    warning?: string
  } | null
}

export const feedsQuery = queryOptions({
  queryKey: ['feeds'],
  queryFn: ({ signal }) => read<Feed[]>('feeds', signal),
  // Downloads and imports run in the background on the backend.
  refetchInterval: ({ state }) => state.data?.some((feed) => feed.job !== '') ? 1_000 : 60_000,
})

export type FeedAction =
  | { type: 'preview' }
  | { type: 'import'; previewID: string; autoRefresh: boolean }
  | { type: 'auto-refresh'; enabled: boolean }
  | { type: 'remove' }

export function changeFeed(id: string, action: FeedAction) {
  const path = `feeds/${encodeURIComponent(id)}`
  switch (action.type) {
    case 'preview': return send(`${path}/preview`, 'POST', {})
    case 'import': return send(`${path}/import`, 'POST', { preview_id: action.previewID, auto_refresh: action.autoRefresh })
    case 'auto-refresh': return send(path, 'PUT', { auto_refresh: action.enabled })
    case 'remove': return send(path, 'DELETE', {})
  }
}

export function feedPreviewURL(id: string, previewID: string) {
  return `/api/dashboard/feeds/${encodeURIComponent(id)}/previews/${encodeURIComponent(previewID)}`
}

export const checkModes = [
  { value: 'enforce', label: 'Enforce' },
  { value: 'monitor', label: 'Monitor' },
  { value: 'off', label: 'Off' },
] as const
export type CheckMode = (typeof checkModes)[number]['value']
export type CheckModeState = { check: string; mode: CheckMode; default: CheckMode }

export const checkModesQuery = queryOptions({
  queryKey: ['check-modes'],
  queryFn: ({ signal }) => read<{ checks: CheckModeState[] }>('check-modes', signal),
})

export function setCheckMode(check: string, mode: CheckMode) {
  return send<{ check: string; mode: CheckMode }>(`check-modes/${encodeURIComponent(check)}`, 'PUT', { mode })
}

export type RateRule = {
  code: string
  name: string
  dimension: string
  distinct?: string
  window_seconds: number
  threshold: number
  points: number
  mode: CheckMode
}

export type RateRulesView = {
  rules: RateRule[]
  saved: boolean
  defaults: RateRule[]
  counter: string
  dimensions: string[]
  distinct_fields: string[]
}

export const rateRulesQuery = queryOptions({
  queryKey: ['rate-rules'],
  queryFn: ({ signal }) => read<RateRulesView>('rate-rules', signal),
})

export function saveRateRules(rules: RateRule[]) {
  return send<RateRulesView>('rate-rules', 'PUT', { rules })
}

export function resetRateRules() {
  return send<RateRulesView>('rate-rules', 'DELETE', {})
}

export type BackendConfig = {
  rate_limit: { counter: string; rules: number }
  scoring: { verify_at: number; warning_at: number }
  duration: { min_seconds: number; max_seconds: number }
  user_agent_pattern_count: number
  blacklist_feed_network_count: number
  via?: { max_hops: number }
  checks?: { budget_ms: number; timeout_ms: number; names: string[]; timeouts_ms?: Record<string, number> }
}

export const backendConfigQuery = queryOptions({
  queryKey: ['backend-config'],
  queryFn: ({ signal }) => read<BackendConfig>('backend-config', signal),
})

export function readRange(value: unknown): Range {
  return ranges.find((range) => range.value === value)?.value ?? '24h'
}

export function readSearch(search: Record<string, unknown>): EvaluationSearch {
  const page = Number(search.page)
  return {
    range: readRange(search.range),
    page: Number.isInteger(page) && page >= 1 && page <= 10_000 ? page : 1,
    action: decisions.find((decision) => decision.value === search.action)?.value ?? '',
    q: typeof search.q === 'string' ? search.q.trim().slice(0, 128) : '',
  }
}
