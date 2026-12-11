import { useState, type FormEvent } from 'react'
import { QueryCache, QueryClient, QueryClientProvider, useQuery } from '@tanstack/react-query'
import {
  createRootRoute, createRoute, createRouter, Link, Outlet, RouterProvider, useRouterState,
} from '@tanstack/react-router'
import {
  AudioLines, ChevronDown, ChevronLeft, ChevronRight, Database, House, Layers,
  Radio, Search, Server, ShieldCheck, SlidersHorizontal, UserRound,
} from 'lucide-react'
import {
  backendQuery, DashboardAPIError, decisions, evaluationsQuery, overviewQuery, readRange, readSearch, sessionQuery, type Action,
  type BackendStatus, type EvaluationSearch,
} from './api'
import { AccountScreen, RequireSession } from './account'
import { ActivityChart, DecisionChart, Metrics } from './charts'
import {
  EvaluationsTable, integer, QueryMessage, RangePicker, RefreshButton, RefreshError, utc,
} from './components'
import { FeaturesScreen } from './features'
import { TelemetryScreen } from './telemetry'

const nav = [
  { to: '/', label: 'Overview', icon: House },
  { to: '/evaluations', label: 'Evaluations', icon: Layers },
  { to: '/features', label: 'Features & rules', icon: SlidersHorizontal },
  { to: '/telemetry', label: 'Telemetry', icon: Radio },
  { to: '/backend', label: 'Backend status', icon: Server },
  { to: '/account', label: 'Account', icon: UserRound },
] as const

function Shell() {
  const path = useRouterState({ select: (state) => state.location.pathname })
  const { data: session } = useQuery(sessionQuery)
  const active = nav.find(({ to }) => to === path)
  const status = useQuery(backendQuery)
  const demo = status.data?.mode === 'demo'
  const telemetry = status.data?.mode === 'telemetry'
  const info = status.isError ? 'API unavailable' : status.data ? 'API connected' : 'Connecting'
  const tone = status.isError ? 'warning' : status.data ? 'allow' : 'neutral'
  const statusLabel = telemetry ? 'Telemetry backend' : demo ? 'Demo backend' : 'Live backend'
  const statusDetail = telemetry ? 'Live calls from Asterisk' : demo ? 'Sample data' : `Tenant ${status.data?.tenant}`
  return <div className="shell">
    <a className="skip-link" href="#main">Skip to content</a>
    <aside className="sidebar">
      <Link to="/" search={{ range: '24h' }} className="brand">
        <span className="brand-mark"><AudioLines size={37} strokeWidth={2.8} aria-hidden="true" /></span>
        <span><strong>Call Telemetry</strong><small>SIP operations</small></span>
      </Link>
      <nav aria-label="Workspace" className="nav">
        <p className="nav-label">Workspace</p>
        {nav.filter(({ to }) => to !== '/account' || session?.login_required).map(({ to, label, icon: Icon }) => <Link to={to} key={to} title={label} className="nav-link"
          activeOptions={{ exact: true, includeSearch: false }} activeProps={{ className: 'selected' }}>
          <Icon size={22} strokeWidth={1.8} aria-hidden="true" /><span>{label}</span>
        </Link>)}
      </nav>
      <Link to="/backend" className="sidebar-status">
        <span className={`dot ${tone}`} />
        <span><strong>{status.data ? statusLabel : 'Dashboard backend'}</strong>
          <small>{status.data ? statusDetail : info}</small></span>
      </Link>
    </aside>
    <div className="content">
      <header className="topbar">
        <div className="breadcrumb"><span>Workspace</span><span aria-hidden="true">/</span><strong>{active?.label ?? 'Page'}</strong></div>
        <Link to="/backend" className="api-status">
          <span className={`dot ${tone}`} />{info}
          {demo ? <span className="compact-source">Demo</span> : null}
          {telemetry ? <span className="compact-source">Telemetry</span> : null}
        </Link>
      </header>
      <main id="main"><Outlet /></main>
    </div>
  </div>
}

function OverviewScreen() {
  const { range } = overviewRoute.useSearch()
  const navigate = overviewRoute.useNavigate()
  const summary = useQuery(overviewQuery(range))
  const recent = useQuery(evaluationsQuery({ range, action: '', q: '', page: 1 }, 4))
  return <>
    <div className="page-heading">
      <div><h1>Call overview</h1><p>Monitor SIP admission activity and policy decisions.</p></div>
      <div className="page-actions">
        <RangePicker value={range} onChange={(value) => void navigate({ search: { range: value } })} />
        <RefreshButton busy={summary.isFetching || recent.isFetching}
          onClick={() => { void summary.refetch(); void recent.refetch() }} />
      </div>
    </div>
    {summary.data ? <>
      <RefreshError error={summary.error} />
      <Metrics counts={summary.data.totals} />
      <div className="analytics">
        <ActivityChart key={range} buckets={summary.data.series} range={range} />
        <DecisionChart counts={summary.data.totals} />
      </div>
    </> : <section className="panel summary-placeholder">
      <QueryMessage loading={summary.isPending} error={summary.error} retry={() => void summary.refetch()} />
    </section>}
    <section className="panel table-panel" aria-labelledby="recent-title">
      <div className="section-heading">
        <div><h2 id="recent-title">Recent evaluations</h2><p>Latest SIP admission decisions.</p></div>
        <Link to="/evaluations" search={{ range, action: '', q: '', page: 1 }} className="text-button view-all">
          View all <ChevronRight size={17} aria-hidden="true" />
        </Link>
      </div>
      {recent.data ? <>
        <RefreshError error={recent.error} />
        <EvaluationsTable items={recent.data.items} label="Recent evaluations" emptyText="No evaluations in this time range." />
      </> : <QueryMessage loading={recent.isPending} error={recent.error} retry={() => void recent.refetch()} />}
    </section>
  </>
}

function SearchField({ query, onSearch }: { query: string; onSearch: (value: string) => void }) {
  const [value, setValue] = useState(query)
  const { data: status } = useQuery(backendQuery)
  const fields = status?.mode === 'telemetry' ? 'Caller, called number, or source IP' : 'Trunk, request ID, or reason code'
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    onSearch(value.trim())
  }
  return <form className="search-form" role="search" onSubmit={submit}>
    <label className="search-field">
      <Search size={18} aria-hidden="true" />
      <span className="sr-only">Search: {fields}</span>
      <input type="search" value={value} maxLength={128} placeholder={fields}
        onChange={(event) => setValue(event.target.value)} />
    </label>
    <button type="submit" className="button">Search</button>
  </form>
}

function EvaluationsScreen() {
  const search = evaluationsRoute.useSearch()
  const navigate = evaluationsRoute.useNavigate()
  const result = useQuery(evaluationsQuery(search))
  const page = result.data
  const pages = page ? Math.min(10_000, Math.max(1, Math.ceil(page.total / page.limit))) : 1
  const update = (partial: Partial<EvaluationSearch>) => void navigate({ search: { ...search, page: 1, ...partial } })
  return <>
    <div className="page-heading">
      <div><h1>Evaluations</h1><p>Search SIP admission decisions and inspect detector results.</p></div>
      <div className="page-actions">
        <RangePicker value={search.range} onChange={(range) => update({ range })} />
        <RefreshButton busy={result.isFetching} onClick={() => void result.refetch()} />
      </div>
    </div>
    <section className="panel table-panel log-panel" aria-label="Evaluation log">
      <div className="filters">
        <SearchField key={search.q} query={search.q} onSearch={(q) => update({ q })} />
        <label className="select-wrap">
          <span className="sr-only">Proposed action</span>
          <select value={search.action} onChange={(event) => update({ action: event.target.value as Action | '' })}>
            <option value="">All decisions</option>
            {decisions.map((decision) => <option key={decision.value} value={decision.value}>{decision.label}</option>)}
          </select>
          <ChevronDown size={16} aria-hidden="true" />
        </label>
        {search.action || search.q
          ? <button type="button" className="text-button" onClick={() => update({ action: '', q: '' })}>Clear filters</button>
          : null}
      </div>
      {page ? <>
        <RefreshError error={result.error} />
        <EvaluationsTable items={page.items} label="Evaluation log results" emptyText={
          search.page > pages ? 'This page is outside the current results.' : 'No evaluations match these filters.'
        } />
        <footer className="pagination">
          <span role="status">{page.items.length > 0
            ? `${integer.format((page.page - 1) * page.limit + 1)}–${integer.format((page.page - 1) * page.limit + page.items.length)} of ${integer.format(page.total)} evaluations`
            : `${integer.format(page.total)} evaluations`}</span>
          <div>
            <button type="button" className="icon-button" aria-label="Previous page" disabled={search.page <= 1}
              onClick={() => update({ page: Math.min(search.page - 1, pages) })}><ChevronLeft size={19} /></button>
            <span>Page {integer.format(search.page)} of {integer.format(pages)}</span>
            <button type="button" className="icon-button" aria-label="Next page" disabled={search.page >= pages}
              onClick={() => update({ page: search.page + 1 })}><ChevronRight size={19} /></button>
          </div>
        </footer>
      </> : <QueryMessage loading={result.isPending} error={result.error} retry={() => void result.refetch()} />}
    </section>
  </>
}

const statusLabels: Record<BackendStatus['audit'], string> = {
  ready: 'Ready', unavailable: 'Unavailable', sample: 'Sample data', not_configured: 'Not configured', '': '—',
}

function BackendScreen() {
  const status = useQuery(backendQuery)
  const data = status.data
  const services = data ? (data.mode === 'telemetry' ? [
    { name: 'Dashboard API', detail: 'Serves overview, evaluation history, and health checks.', icon: Server, state: 'ready' },
    { name: 'Telemetry backend', detail: 'cmd/call-telemetry-backend — runs the per-call checks reported by Asterisk.', icon: Database, state: data.telemetry ?? 'unavailable' },
    { name: 'Cache (Redis)', detail: 'Backs the call-rate and device-instance checks.', icon: ShieldCheck, state: data.cache ?? 'unavailable' },
  ] as const : [
    { name: 'Dashboard API', detail: 'Serves the overview, evaluation history, and health checks.', icon: Server, state: 'ready' },
    { name: 'Audit storage', detail: 'Supplies recorded SIP admission decisions.', icon: Database, state: data.audit },
    { name: 'Evaluation API', detail: 'Reports whether a current trunk policy snapshot is available.', icon: ShieldCheck, state: data.evaluator },
  ] as const) : []
  const subtitle = data?.mode === 'telemetry' ? 'Telemetry backend · Live calls from Asterisk'
    : data?.mode === 'demo' ? 'Demo backend · Sample data' : `Live backend · Tenant ${data?.tenant}`
  return <>
    <div className="page-heading">
      <div><h1>Backend status</h1><p>Check dashboard connectivity, audit access, and evaluator readiness.</p></div>
      <div className="page-actions"><RefreshButton busy={status.isFetching} onClick={() => void status.refetch()} label="Run checks" /></div>
    </div>
    {data ? <>
      <RefreshError error={status.error} />
      <section className="panel service-panel">
        <div className="section-heading">
          <div><h2>Services</h2><p>{subtitle}</p></div>
          <time dateTime={data.checked_at}>Checked {utc(data.checked_at)}</time>
        </div>
        <ul className="services">
          {services.map(({ name, detail, icon: Icon, state }) => <li key={name}>
            <span className="metric-icon volume"><Icon size={21} aria-hidden="true" /></span>
            <div><h3>{name}</h3><p>{detail}</p></div>
            <span className={`badge ${state === 'ready' ? 'allow' : state === 'unavailable' ? 'warning' : 'neutral'}`}>
              <span className={`dot ${state === 'ready' ? 'allow' : state === 'unavailable' ? 'warning' : 'neutral'}`} />
              {statusLabels[state]}
            </span>
          </li>)}
        </ul>
      </section>
    </> : <div className="panel summary-placeholder">
      <QueryMessage loading={status.isPending} error={status.error} retry={() => void status.refetch()} />
    </div>}
  </>
}

const rootRoute = createRootRoute({
  component: () => <RequireSession><Shell /></RequireSession>,
  notFoundComponent: () => <div className="panel query-message">
    Page not found. <Link className="text-button" to="/" search={{ range: '24h' }}>Back to overview</Link>
  </div>,
})
const overviewRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/',
  validateSearch: (search) => ({ range: readRange(search.range) }),
  component: OverviewScreen,
})
const evaluationsRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/evaluations',
  validateSearch: readSearch,
  component: EvaluationsScreen,
})
const backendRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/backend',
  component: BackendScreen,
})
const featuresRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/features',
  validateSearch: (search): { trunk?: string } => typeof search.trunk === 'string' ? { trunk: search.trunk } : {},
  component: function FeaturesRoute() {
    const { trunk } = featuresRoute.useSearch()
    const navigate = featuresRoute.useNavigate()
    return <FeaturesScreen selectedTrunk={trunk} onTrunkChange={(value) => void navigate({ search: { trunk: value } })} />
  },
})
const telemetryRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/telemetry',
  component: TelemetryScreen,
})
const accountRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/account',
  component: AccountScreen,
})
const router = createRouter({
  routeTree: rootRoute.addChildren([overviewRoute, evaluationsRoute, featuresRoute, telemetryRoute, backendRoute, accountRoute]),
  scrollRestoration: true,
})

declare module '@tanstack/react-router' {
  interface Register { router: typeof router }
}

const queryClient: QueryClient = new QueryClient({
  queryCache: new QueryCache({
    // The session expired or was ended elsewhere: show the sign-in form.
    onError: (error) => {
      if (error instanceof DashboardAPIError && error.status === 401) {
        void queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey })
      }
    },
  }),
  defaultOptions: { queries: { staleTime: 15_000, retry: 1, refetchOnWindowFocus: false } },
})

export function App() {
  return <QueryClientProvider client={queryClient}><RouterProvider router={router} /></QueryClientProvider>
}
