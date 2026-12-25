import { useContext, useState } from 'react'
import { api, type Role, type Session, type Token, type User } from './api'
import { SessionContext } from './session'
import { Confirm, Form, Input, Problem, date, message, useAction, useLoad } from './ui'

const roles: Record<Role, [string, string]> = {
  viewer: ['Viewer', 'Sees everything except people and the audit log.'],
  operator: ['Operator', 'Also tests connections, starts scans and takes on alerts. Will prepare renewals once those exist.'],
  approver: ['Approver', 'Sees everything and the audit log, and takes on alerts. Will approve renewals once those exist.'],
  admin: ['Administrator', 'Does everything, including connections, alert settings and people.'],
}

function RoleSelect(props: React.ComponentProps<'select'>) {
  return <select {...props}>{Object.entries(roles).map(([id, [name]]) => <option key={id} value={id}>{name}</option>)}</select>
}

export function People() {
  const { data, error, reload } = useLoad<{ users: User[] }>('/users')
  const me = useContext(SessionContext)?.user.id
  const [adding, setAdding] = useState(false)
  const [resetting, setResetting] = useState<User>()
  const [role, setRole] = useState<Role>('viewer')
  const change = useAction()
  const update = (u: User, body: object) => change.run(async () => {
    await api('PATCH', `/users/${u.id}`, body)
    await reload()
  })
  return (
    <>
      <header className="page">
        <h1>People</h1>
        {!adding && <button className="primary" onClick={() => setAdding(true)}>Add person</button>}
      </header>
      {adding && (
        <section>
          <h2>Add a person</h2>
          <Form submit="Add person" busyLabel="Adding…" secondary={<button type="button" onClick={() => setAdding(false)}>Cancel</button>}
            onSubmit={async (v) => { await api('POST', '/users', v); setAdding(false); await reload() }}>
            <Input label="Name" name="display_name" required maxLength={100} />
            <Input label="Username" name="username" required autoCapitalize="none" autoComplete="off" />
            <div className="field">
              <label htmlFor="new-role">Role</label>
              <RoleSelect id="new-role" name="role" value={role} onChange={(e) => setRole(e.target.value as Role)} />
              <p className="help">{roles[role][1]}</p>
            </div>
            <Input label="First password" name="password" type="password" required minLength={12} autoComplete="new-password" help="At least 12 characters. Ask the person to change it after signing in." />
          </Form>
        </section>
      )}
      <Problem>{error || change.error}</Problem>
      {data && (
        <div className="scroll">
          <table>
            <thead><tr><th scope="col">Name</th><th scope="col">Username</th><th scope="col">Role</th><th scope="col">Access</th><th scope="col"><span className="hidden">Actions</span></th></tr></thead>
            <tbody>
              {data.users.map((u) => (
                <tr key={u.id} className={u.disabled ? 'off' : ''}>
                  <th scope="row">{u.display_name}{u.id === me && ' (you)'}</th>
                  <td>{u.username}</td>
                  <td>{u.id === me ? roles[u.role][0]
                    : <RoleSelect aria-label={`Role of ${u.display_name}`} value={u.role} disabled={change.busy} onChange={(e) => void update(u, { role: e.target.value })} />}</td>
                  <td>{u.disabled ? 'Off' : 'On'}</td>
                  <td>{u.id !== me && (
                    <div className="row-actions">
                      <button disabled={change.busy} onClick={() => void update(u, { disabled: !u.disabled })}>{u.disabled ? 'Turn on access' : 'Turn off access'}</button>
                      <button onClick={() => setResetting(u)}>Reset password</button>
                    </div>
                  )}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {resetting && (
        <section>
          <h2>Reset the password of {resetting.display_name}</h2>
          <Form key={resetting.id} submit="Reset password" busyLabel="Resetting…" secondary={<button type="button" onClick={() => setResetting(undefined)}>Cancel</button>}
            onSubmit={async (v) => { await api('PATCH', `/users/${resetting.id}`, v); setResetting(undefined) }}>
            <Input label="New password" name="password" type="password" required minLength={12} autoComplete="new-password" help="This signs the person out everywhere and deletes their API tokens." />
          </Form>
        </section>
      )}
    </>
  )
}

/** What a token can be given besides viewing, in the words of the page. */
const tokenPermissions: Record<string, string> = {
  'connections.test': 'test connections',
  'scans.run': 'start scans',
  'audit.read': 'read the audit log',
  'changes.request': 'request changes',
}

export function Account({ session }: { session: Session }) {
  const { data, error, reload } = useLoad<{ tokens: Token[] }>('/account/tokens')
  const [value, setValue] = useState('')
  const [saved, setSaved] = useState(false)
  const [copied, setCopied] = useState('')
  const [revoking, setRevoking] = useState<Token>()
  return (
    <>
      <header className="page">
        <div>
          <h1>{session.user.display_name}</h1>
          <p className="under">{roles[session.user.role][0]}. {roles[session.user.role][1]}</p>
        </div>
      </header>
      <section>
        <h2>Password</h2>
        <Form submit="Change password" busyLabel="Changing…" onSubmit={async (v, form) => {
          setSaved(false)
          await api('PUT', '/account/password', v)
          form.reset()
          setSaved(true)
          await reload()
        }}>
          <input type="text" name="ignored" autoComplete="username" value={session.user.username} readOnly hidden disabled />
          <Input label="Current password" name="current_password" type="password" required autoComplete="current-password" />
          <Input label="New password" name="new_password" type="password" required minLength={12} autoComplete="new-password" help="At least 12 characters. This signs you out everywhere else and deletes your API tokens." />
        </Form>
        {saved && <p className="done" role="status">Password changed.</p>}
      </section>
      <section>
        <h2>API tokens</h2>
        <p className="lead">Scripts use a token to call the <a href="/api/v1/openapi.yaml">Keyphoenix API</a>. A token can view, plus what you choose when you create it. It can never approve changes or manage connections and people.</p>
        <Problem>{error}</Problem>
        {value && (
          <div className="secret" role="status">
            <h3>Copy the token now</h3>
            <p>Keyphoenix does not store it and cannot show it again.</p>
            <code>{value}</code>
            <div className="actions">
              <button className="primary" onClick={() => navigator.clipboard.writeText(value).then(() => setCopied('Copied.'), (e) => setCopied(message(e)))}>Copy token</button>
              <button onClick={() => { setValue(''); setCopied('') }}>I have saved it</button>
              <span>{copied}</span>
            </div>
          </div>
        )}
        {data && data.tokens.length > 0 && (
          <ul className="rows">
            {data.tokens.map((t) => (
              <li key={t.id}>
                <strong>{t.name}</strong>
                <span>{t.permissions.length > 1 ? `Can view and ${t.permissions.filter((p) => p !== 'view').map((p) => tokenPermissions[p] ?? p).join(', ')}` : 'Can only view'}</span>
                <span>{Date.parse(t.expires_at) < Date.now() ? 'Expired' : 'Expires'} {date(t.expires_at)}</span>
                <span className="when">{t.last_used_at ? `Last used ${date(t.last_used_at)}` : 'Never used'}</span>
                <button onClick={() => setRevoking(t)}>Revoke</button>
              </li>
            ))}
          </ul>
        )}
        <Form submit="Create token" busyLabel="Creating…" onSubmit={async (v, form) => {
          const permissions = Object.keys(tokenPermissions).filter((p) => v['may:' + p] === 'true')
          const out = await api<{ value: string }>('POST', '/account/tokens', { name: v.name, days: Number(v.days), permissions })
          form.reset()
          setValue(out.value)
          await reload()
        }}>
          <div className="pair">
            <Input label="What is it for?" name="name" required maxLength={100} />
            <Input label="Valid for (days)" name="days" type="number" min={1} max={365} defaultValue={90} required />
          </div>
          {Object.keys(tokenPermissions).some((p) => session.permissions.includes(p)) && (
            <fieldset className="field">
              <legend>Besides viewing, the token may</legend>
              {Object.entries(tokenPermissions).filter(([p]) => session.permissions.includes(p)).map(([p, label]) => (
                <div className="check" key={p}>
                  <label><input type="checkbox" name={'may:' + p} value="true" /> {label}</label>
                </div>
              ))}
              <p className="help">Choose only what the script needs. A token with nothing chosen can only view.</p>
            </fieldset>
          )}
        </Form>
        <Confirm open={!!revoking} title={`Revoke ${revoking?.name ?? ''}?`} action="Revoke token" busyLabel="Revoking…" onClose={() => setRevoking(undefined)}
          onConfirm={async () => { await api('DELETE', `/account/tokens/${revoking?.id}`); setRevoking(undefined); await reload() }}>
          <p>Scripts that use it stop working at once.</p>
        </Confirm>
      </section>
    </>
  )
}
