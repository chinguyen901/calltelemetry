import { useState, type FormEvent, type ReactNode } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AudioLines, ChevronDown } from 'lucide-react'
import {
  accountsQuery, actionsQuery, changePassword, createAccount, roles, sessionQuery, signIn, signOut, updateAccount,
  type Account, type AccountUpdate, type Role,
} from './api'
import { QueryMessage, RefreshError, utc } from './components'
import './features.css'

// Matches minPasswordLength and maxPasswordLength in internal/dashboard/accounts.go.
const passwordLength = { minLength: 12, maxLength: 128 }

function ErrorText({ error }: { error: Error | null }) {
  return error ? <p className="rule-error" role="alert">{error.message}</p> : null
}

// useCanEdit hides controls the signed-in role can't use. The API enforces it.
export function useCanEdit() {
  const { data } = useQuery(sessionQuery)
  return data?.role === 'operator' || data?.role === 'admin'
}

export function RequireSession({ children }: { children: ReactNode }) {
  const session = useQuery(sessionQuery)
  if (!session.data) {
    return <main><section className="panel">
      <QueryMessage loading={session.isPending} error={session.error} retry={() => void session.refetch()} />
    </section></main>
  }
  return session.data.login_required && !session.data.username ? <SignIn /> : children
}

function SignIn() {
  const queryClient = useQueryClient()
  const login = useMutation({
    mutationFn: signIn,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: sessionQuery.queryKey }),
  })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    login.mutate({ username: String(data.get('username')), password: String(data.get('password')) })
  }
  return <main className="sign-in">
    <form className="panel" onSubmit={submit} aria-labelledby="sign-in-title">
      <span className="brand-mark"><AudioLines size={37} strokeWidth={2.8} aria-hidden="true" /></span>
      <h1 id="sign-in-title">Sign in to Call Telemetry</h1>
      <label className="rule-field">Username
        <input name="username" required maxLength={64} autoComplete="username" autoCapitalize="none" spellCheck={false} autoFocus /></label>
      <label className="rule-field">Password
        <input name="password" type="password" required maxLength={passwordLength.maxLength} autoComplete="current-password" /></label>
      <ErrorText error={login.error} />
      <button type="submit" className="button primary" disabled={login.isPending}>{login.isPending ? 'Signing in…' : 'Sign in'}</button>
    </form>
  </main>
}

export function AccountScreen() {
  const { data } = useQuery(sessionQuery)
  // Reloading drops everything the previous account had loaded.
  const leave = useMutation({ mutationFn: signOut, onSuccess: () => window.location.assign('/') })
  if (!data?.login_required) {
    return <section className="panel query-message">Sign-in is not set up on this dashboard.</section>
  }
  return <>
    <div className="page-heading">
      <div><h1>Account</h1><p>Signed in as {data.username} ({data.role}).</p></div>
      <div className="page-actions">
        <button type="button" className="button" disabled={leave.isPending} onClick={() => leave.mutate()}>Sign out</button>
      </div>
    </div>
    <ErrorText error={leave.error} />
    <PasswordPanel username={data.username} />
    {data.role === 'admin' ? <><AccountsPanel self={data.username} /><ActionsPanel /></> : null}
  </>
}

function PasswordPanel({ username }: { username: string }) {
  const change = useMutation({ mutationFn: changePassword, onSuccess: () => window.location.assign('/') })
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    change.mutate({ current: String(data.get('current')), new: String(data.get('new')) })
  }
  return <section className="panel table-panel" aria-labelledby="password-heading">
    <div className="section-heading"><div><h2 id="password-heading">Change password</h2>
      <p>At least {passwordLength.minLength} characters. You sign in again afterwards, on every device.</p></div></div>
    <form className="account-form" onSubmit={submit}>
      <input type="text" name="username" value={username} readOnly autoComplete="username" className="sr-only" tabIndex={-1} aria-hidden="true" />
      <label className="rule-field">Current password
        <input name="current" type="password" required maxLength={passwordLength.maxLength} autoComplete="current-password" /></label>
      <label className="rule-field">New password
        <input name="new" type="password" required {...passwordLength} autoComplete="new-password" /></label>
      <button type="submit" className="button primary" disabled={change.isPending}>Change</button>
    </form>
    <ErrorText error={change.error} />
  </section>
}

function RoleOptions() {
  return roles.map(({ value, label }) => <option key={value} value={value}>{label}</option>)
}

function AccountsPanel({ self }: { self: string }) {
  const queryClient = useQueryClient()
  const accounts = useQuery(accountsQuery)
  const refresh = () => Promise.all([accountsQuery, actionsQuery].map(({ queryKey }) => queryClient.invalidateQueries({ queryKey })))
  const create = useMutation({ mutationFn: createAccount, onSuccess: refresh })
  const update = useMutation({
    mutationFn: ({ username, change }: { username: string; change: AccountUpdate }) => updateAccount(username, change),
    onSettled: refresh,
  })
  const [resetting, setResetting] = useState('')

  function submitNew(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    create.mutate({
      username: String(data.get('username')).trim().toLowerCase(), password: String(data.get('password')), role: data.get('role') as Role,
    }, { onSuccess: () => form.reset() })
  }
  function submitReset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const password = String(new FormData(event.currentTarget).get('password'))
    update.mutate({ username: resetting, change: { password } }, { onSuccess: () => setResetting('') })
  }
  function toggle({ username, disabled }: Account) {
    if (disabled || window.confirm(`Disable ${username}? They are signed out immediately.`)) {
      update.mutate({ username, change: { disabled: !disabled } })
    }
  }

  return <section className="panel table-panel" aria-labelledby="accounts-heading">
    <div className="section-heading"><div><h2 id="accounts-heading">Accounts</h2>
      <p>Viewers read, operators also change lists and rules, and admins also manage accounts.</p></div></div>
    <form className="account-form" onSubmit={submitNew}>
      <label className="rule-field">Username
        <input name="username" required maxLength={64} autoComplete="off" autoCapitalize="none" spellCheck={false} /></label>
      <label className="rule-field">Initial password
        <input name="password" type="password" required {...passwordLength} autoComplete="new-password" /></label>
      <label className="rule-field">Role
        <span className="select-wrap"><select name="role"><RoleOptions /></select><ChevronDown size={16} aria-hidden="true" /></span></label>
      <button type="submit" className="button primary" disabled={create.isPending}>Add</button>
    </form>
    <ErrorText error={create.error ?? update.error} />
    {resetting ? <form className="account-form" onSubmit={submitReset} aria-label={`Reset password for ${resetting}`}>
      <label className="rule-field">New password for {resetting}
        <input name="password" type="password" required {...passwordLength} autoComplete="new-password" autoFocus /></label>
      <button type="submit" className="button primary" disabled={update.isPending}>Reset password</button>
      <button type="button" className="button" onClick={() => setResetting('')}>Cancel</button>
    </form> : null}
    {accounts.data ? <>
      <RefreshError error={accounts.error} />
      <div className="table-scroll" tabIndex={0} role="region" aria-label="Accounts">
        <table className="wide-table">
          <thead><tr><th scope="col">Username</th><th scope="col">Role</th><th scope="col">Created</th><th scope="col">Actions</th></tr></thead>
          <tbody>{accounts.data.map((account) => <tr key={account.username}>
            <td>{account.username}{account.disabled ? <> <span className="badge neutral">Disabled</span></> : null}</td>
            <td><span className="select-wrap"><select value={account.role} aria-label={`Role of ${account.username}`}
              disabled={update.isPending || account.username === self}
              onChange={(event) => update.mutate({ username: account.username, change: { role: event.currentTarget.value as Role } })}>
              <RoleOptions /></select><ChevronDown size={16} aria-hidden="true" /></span></td>
            <td><time dateTime={account.created_at}>{utc(account.created_at)}</time></td>
            <td>{account.username === self ? <span className="muted">You</span> : <span className="account-actions">
              <button type="button" className="text-button" onClick={() => setResetting(account.username)}>Reset password</button>
              <button type="button" className="text-button" disabled={update.isPending} onClick={() => toggle(account)}>
                {account.disabled ? 'Enable' : 'Disable'}</button>
            </span>}</td>
          </tr>)}</tbody>
        </table>
      </div>
    </> : <QueryMessage loading={accounts.isPending} error={accounts.error} retry={() => void accounts.refetch()} />}
  </section>
}

function ActionsPanel() {
  const actions = useQuery(actionsQuery)
  return <section className="panel table-panel" aria-labelledby="actions-heading">
    <div className="section-heading"><div><h2 id="actions-heading">Recent changes</h2>
      <p>Sign-ins and every change made through this dashboard.</p></div></div>
    {actions.data ? <>
      <RefreshError error={actions.error} />
      <div className="table-scroll" tabIndex={0} role="region" aria-label="Recent changes">
        <table className="wide-table">
          <thead><tr><th scope="col">Time</th><th scope="col">Account</th><th scope="col">Change</th><th scope="col">Detail</th><th scope="col">Result</th></tr></thead>
          <tbody>{actions.data.map((action, index) => <tr key={action.occurred_at + index}>
            <td><time dateTime={action.occurred_at}>{utc(action.occurred_at)}</time></td>
            <td>{action.username}</td><td>{action.action}</td><td className="action-detail"><code>{action.detail || '—'}</code></td>
            <td><span className={`badge ${action.status < 400 ? 'allow' : 'warning'}`}>{action.status < 400 ? 'Done' : `Refused (${action.status})`}</span></td>
          </tr>)}</tbody>
        </table>
      </div>
    </> : <QueryMessage loading={actions.isPending} error={actions.error} retry={() => void actions.refetch()} />}
  </section>
}
