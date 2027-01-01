import '@fontsource-variable/atkinson-hyperlegible-next/wght.css'
import '@fontsource-variable/atkinson-hyperlegible-mono/wght.css'
import './style.css'
import { StrictMode, useCallback, useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Link, NavLink, Route, Routes } from 'react-router'
import { AlertSettingsPage, Alerts } from './alerts'
import { ApiError, api, whenSignedOut, type Session } from './api'
import { ConnectionPage, Connections, NewConnection } from './connections'
import { CredentialPageView, Credentials } from './credentials'
import { Account, People } from './people'
import { SessionContext } from './session'
import { Form, Input, Problem, message } from './ui'

type Setup = { needed: boolean; enabled: boolean }

function App() {
  const [session, setSession] = useState<Session | null>()
  const [setup, setSetup] = useState<Setup>()
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      setSetup(await api<Setup>('GET', '/setup'))
      setSession(await api<Session>('GET', '/session'))
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setSession(null)
      else setError(message(e))
    }
  }, [])
  useEffect(() => {
    whenSignedOut(() => setSession(null))
    void load()
  }, [load])

  if (error) return <main className="door"><Problem>{error}</Problem><button onClick={() => location.reload()}>Try again</button></main>
  if (session === undefined || !setup) return null
  if (!session) return setup.needed ? <FirstRun setup={setup} onDone={load} /> : <SignIn onDone={load} />
  const can = (p: string) => session.permissions.includes(p)
  const signOut = async () => { await api('DELETE', '/session').catch(() => {}); setSession(null) }
  return (
    <SessionContext value={session}>
      <a className="skip" href="#main">Skip to content</a>
      <nav aria-label="Main">
        <Link className="brand" to="/"><Mark />Keyphoenix</Link>
        <NavLink to="/credentials">Credentials</NavLink>
        <NavLink to="/" end className={({ isActive }) => (isActive || location.pathname.startsWith('/connections') ? 'active' : '')}>Connections</NavLink>
        <NavLink to="/alerts">Alerts</NavLink>
        {can('users.manage') && <NavLink to="/people">People</NavLink>}
        <NavLink to="/account" className="account">{session.user.display_name}</NavLink>
        <button onClick={() => void signOut()}>Sign out</button>
      </nav>
      <main id="main" tabIndex={-1}>
        <Routes>
          <Route path="/" element={<Connections />} />
          <Route path="/connections/new" element={<NewConnection />} />
          <Route path="/connections/:id" element={<ConnectionPage />} />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/alerts/settings" element={<AlertSettingsPage />} />
          <Route path="/credentials" element={<Credentials />} />
          <Route path="/credentials/:id" element={<CredentialPageView />} />
          <Route path="/people" element={<People />} />
          <Route path="/account" element={<Account session={session} />} />
          <Route path="*" element={<><h1>Page not found</h1><p><Link to="/">Go to connections</Link></p></>} />
        </Routes>
      </main>
    </SessionContext>
  )
}

function Mark() {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true">
      <path d="M9 6v20M13 18l9 8" stroke="currentColor" strokeWidth="4" strokeLinecap="round" fill="none" />
      <path d="M11 18c6 0 11-4 12-11-5 1-10 4-12 11Z" className="flame" />
    </svg>
  )
}

function SignIn({ onDone }: { onDone: () => Promise<void> }) {
  return (
    <main className="door">
      <p className="brand"><Mark />Keyphoenix</p>
      <h1>Sign in</h1>
      <Form submit="Sign in" busyLabel="Signing in…" onSubmit={async (v) => { await api('POST', '/session', v); await onDone() }}>
        <Input label="Username" name="username" required autoComplete="username" autoCapitalize="none" autoFocus />
        <Input label="Password" name="password" type="password" required autoComplete="current-password" />
      </Form>
    </main>
  )
}

function FirstRun({ setup, onDone }: { setup: Setup; onDone: () => Promise<void> }) {
  return (
    <main className="door">
      <p className="brand"><Mark />Keyphoenix</p>
      <h1>Create the first administrator</h1>
      {setup.enabled ? (
        <Form submit="Create administrator" busyLabel="Creating…" onSubmit={async (v) => {
          await api('POST', '/setup', v)
          await api('POST', '/session', { username: v.username, password: v.password })
          await onDone()
        }}>
          <Input label="Setup token" name="setup_token" type="password" required autoComplete="off" help="The value you chose for KEYPHOENIX_SETUP_TOKEN when you installed Keyphoenix." />
          <Input label="Your name" name="display_name" required maxLength={100} autoComplete="name" />
          <Input label="Username" name="username" required autoComplete="username" autoCapitalize="none" />
          <Input label="Password" name="password" type="password" required minLength={12} autoComplete="new-password" help="At least 12 characters." />
        </Form>
      ) : (
        <>
          <p>Set <code>KEYPHOENIX_SETUP_TOKEN</code> on the server to a long random value and restart it. Then come back and enter that value here.</p>
          <p>This makes sure that only the person who installed Keyphoenix can create the first account.</p>
        </>
      )}
    </main>
  )
}

createRoot(document.getElementById('root')!).render(<StrictMode><BrowserRouter><App /></BrowserRouter></StrictMode>)
