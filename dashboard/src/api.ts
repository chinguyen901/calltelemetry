import { queryOptions } from '@tanstack/react-query'

export const ranges = [
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
] as const
export type Range = (typeof ranges)[number]['value']

export const decisions = [
  { value: 'allow', label: 'Allowed' },
  { value: 'verify', label: 'Needs verification' },
  { value: 'reject', label: 'Rejected' },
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
type ServiceState = 'sample' | 'ready' | 'unavailable' | 'not_configured'
export type BackendStatus = {
  mode: 'demo' | 'live'
  tenant: string
  audit: ServiceState
  evaluator: ServiceState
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

function send<T>(path: string, method: 'POST' | 'PUT', body: object) {
  return request<T>(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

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
  { value: 'low', label: 'Low' },
  { value: 'medium', label: 'Medium' },
  { value: 'high', label: 'High' },
] as const
export type AlertLevel = (typeof alertLevels)[number]['value']

export type TelemetryEvent = {
  received_at: string
  caller: string
  called: string
  alert_lvl: AlertLevel | string
  details: Record<string, unknown>
}

export const telemetryQuery = queryOptions({
  queryKey: ['telemetry'],
  queryFn: ({ signal }) => read<TelemetryEvent[]>('telemetry?limit=100', signal),
  refetchInterval: 4_000,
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
