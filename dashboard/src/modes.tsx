import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDown } from 'lucide-react'
import { useCanEdit } from './account'
import {
  checkModes, checkModesQuery, DashboardAPIError, setCheckMode, type CheckMode, type CheckModeState,
} from './api'
import { QueryMessage, RefreshError } from './components'

// Names and one-line descriptions of the backend's checks, by check name.
export const checkLabels: Record<string, { name: string; detail: string }> = {
  number_blacklist: { name: 'Number blacklist', detail: 'Caller number on the confirmed blacklist.' },
  ip_blacklist: { name: 'Source IP blacklist', detail: 'Sender IP on the blacklist or an imported third-party source.' },
  verstat: { name: 'STIR/SHAKEN verstat', detail: 'Verification status failed or missing.' },
  attestation: { name: 'Attestation', detail: 'Gateway (C) attestation.' },
  user_agent: { name: 'User-Agent', detail: 'Known scanner or attack tool.' },
  via: { name: 'Via headers', detail: 'Malformed, too many or listed hops.' },
  call_rate: { name: 'Call rate', detail: 'Too many calls from one number or one IP. Uses Redis.' },
  device_instance: { name: 'Device instance', detail: 'One device calling as many numbers. Uses Redis.' },
  duration: { name: 'Call duration', detail: 'Checked at hang-up: too short or too long.' },
}

const modeLabel = Object.fromEntries(checkModes.map(({ value, label }) => [value, label])) as Record<CheckMode, string>
const modeTone: Record<CheckMode, string> = { enforce: 'required', monitor: 'verify', off: 'neutral' }

export function ModeBadge({ mode }: { mode: CheckMode | 'mixed' }) {
  if (mode === 'mixed') return <span className="badge neutral">Mixed</span>
  return <span className={`badge ${modeTone[mode]}`}>{modeLabel[mode]}</span>
}

// summarizeModes gives one mode for a group of checks, or 'mixed'.
export function summarizeModes(states: CheckModeState[] | undefined, checks: readonly string[]): CheckMode | 'mixed' | undefined {
  const modes = new Set(states?.filter((state) => checks.includes(state.check)).map((state) => state.mode))
  if (modes.size === 0) return undefined
  return modes.size === 1 ? [...modes][0] : 'mixed'
}

export function CheckModesPanel() {
  const queryClient = useQueryClient()
  const result = useQuery(checkModesQuery)
  const canEdit = useCanEdit()
  const change = useMutation({
    mutationFn: ({ check, mode }: { check: string; mode: CheckMode }) => setCheckMode(check, mode),
    onSettled: () => queryClient.invalidateQueries({ queryKey: checkModesQuery.queryKey }),
  })
  return <section className="panel table-panel" aria-labelledby="check-modes-heading">
    <div className="section-heading">
      <div><h2 id="check-modes-heading">Check modes</h2>
        <p><strong>Enforce</strong> scores a check's findings. <strong>Monitor</strong> runs it and records what it finds without
          scoring, so you can see what a check would do before relying on it. <strong>Off</strong> skips it. Changes apply to the
          next call.</p></div>
    </div>
    {change.error ? <p className="rule-error" role="alert">
      {change.error instanceof DashboardAPIError ? change.error.message : 'The request failed.'}
    </p> : null}
    {result.data ? <>
      <RefreshError error={result.error} />
      <div className="table-scroll" tabIndex={0} role="region" aria-label="Check modes">
        <table className="wide-table">
          <thead><tr><th scope="col">Check</th><th scope="col">Flags</th><th scope="col">Mode</th><th scope="col">Default</th></tr></thead>
          <tbody>{result.data.checks.map((state) => {
            const label = checkLabels[state.check] ?? { name: state.check, detail: '' }
            return <tr key={state.check}>
              <td>{label.name}</td>
              <td>{label.detail}</td>
              <td>{canEdit
                ? <span className="select-wrap"><select value={state.mode} aria-label={`Mode of ${label.name}`}
                  disabled={change.isPending}
                  onChange={(event) => change.mutate({ check: state.check, mode: event.currentTarget.value as CheckMode })}>
                  {checkModes.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
                </select><ChevronDown size={16} aria-hidden="true" /></span>
                : <ModeBadge mode={state.mode} />}</td>
              <td>{modeLabel[state.default]}</td>
            </tr>
          })}</tbody>
        </table>
      </div>
    </> : <QueryMessage loading={result.isPending} error={result.error} retry={() => void result.refetch()} />}
  </section>
}
