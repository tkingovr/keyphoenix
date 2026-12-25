import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { api, type Alert, type AlertMessage, type AlertOverview, type AlertSettings, type Channel } from './api'
import { DemoLabel } from './connections'
import { useCan } from './session'
import { Foreign, Unknown } from './text'
import { Confirm, Form, Input, Problem, date, dateTime, message, useAction, useLoad } from './ui'

const pageSize = 50
const kinds: Record<NonNullable<Alert['credential_kind']>, string> = {
  client_secret: 'Client secret', certificate: 'Certificate', saml_signing_certificate: 'SAML signing certificate',
}
const endings: Record<NonNullable<Alert['resolution']>, string> = {
  credential_removed: 'It is no longer at the provider.', connection_removed: 'The connection was removed.', expiry_changed: 'Its expiry date changed.',
  not_signing: 'Another certificate signs now.', out_of_range: 'It is outside the thresholds.', over: 'The problem is over.',
}

export function Alerts() {
  const [state, setState] = useState<'open' | 'resolved'>('open')
  const [page, setPage] = useState(0)
  const { data, error, reload } = useLoad<{ alerts: Alert[]; total: number }>(`/alerts?state=${state}&limit=${pageSize}&offset=${page * pageSize}`)
  const overview = useLoad<AlertOverview>('/alerts/settings')
  const manage = useCan('alerts.manage')
  const acknowledge = useCan('alerts.acknowledge')
  const show = (s: typeof state) => { setState(s); setPage(0) }
  // While the next list loads, the old one must not appear under the new heading.
  const alerts = data?.alerts.filter((a) => !!a.resolved_at === (state === 'resolved'))
  return (
    <>
      <header className="page">
        <h1>Alerts</h1>
        {manage && <Link className="button" to="/alerts/settings">Alert settings</Link>}
      </header>
      <Problem>{error || overview.error}</Problem>
      {overview.data && <Watch overview={overview.data} />}
      <div className="switch" role="group" aria-label="Which alerts">
        <button aria-pressed={state === 'open'} onClick={() => show('open')}>Open</button>
        <button aria-pressed={state === 'resolved'} onClick={() => show('resolved')}>Resolved</button>
      </div>
      {alerts && data?.total === 0 && (
        <p className="none">{state === 'resolved' ? 'No alert has been resolved yet.' : 'No open alerts. Keyphoenix can only warn about credentials that a scan has found.'}</p>
      )}
      {alerts && state === 'open' && acknowledge && alerts.some((a) => !a.acknowledged_at) && <p className="lead none">Taking an alert on stops it from being repeated until the next threshold. It stays open until the credential is gone.</p>}
      {alerts && alerts.length > 0 && <ul className="alerts">{alerts.map((a) => <Row key={a.id} alert={a} onDone={reload} />)}</ul>}
      {data && data.total > pageSize && (
        <div className="actions">
          <button disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
          <span>{page * pageSize + 1} to {Math.min(data.total, (page + 1) * pageSize)} of {data.total}</span>
          <button disabled={(page + 1) * pageSize >= data.total} onClick={() => setPage(page + 1)}>Next</button>
        </div>
      )}
      <Messages />
    </>
  )
}

/** Says so when alerts cannot reach anyone. */
function Watch({ overview: o }: { overview: AlertOverview }) {
  const manage = useCan('alerts.manage')
  if (!o.checked_at || Date.now() - Date.parse(o.checked_at) > 10 * 60_000) {
    return <p className="warning" role="alert"><strong>Nobody is watching.</strong> The Keyphoenix worker {o.checked_at ? `last looked for due alerts on ${dateTime(o.checked_at)}` : 'has not looked for due alerts yet'}. Check that it is running.</p>
  }
  if (o.channels === 0) {
    return <p className="warning">Alerts appear only on this page. {manage ? <Link to="/alerts/settings">Add an email address or webhook</Link> : 'An administrator can add an email address or webhook'} so that they reach people.</p>
  }
  return null
}

function Countdown({ alert: a }: { alert: Alert }) {
  const tone = `countdown${a.critical ? ' critical' : ''}`
  if (!a.expires_at) return <p className={tone}><strong>Problem</strong></p>
  const left = Math.ceil((Date.parse(a.expires_at) - Date.now()) / 86_400_000)
  if (left <= 0) return <p className={tone}><strong>Expired</strong> {date(a.expires_at)}</p>
  return <p className={tone}><strong>{left} {left === 1 ? 'day' : 'days'}</strong> until {date(a.expires_at)}</p>
}

function Row({ alert: a, onDone }: { alert: Alert; onDone: () => Promise<void> }) {
  const { busy, error, run } = useAction()
  const may = useCan('alerts.acknowledge')
  const name = a.subject ? <Foreign>{a.subject}</Foreign> : <Unknown>No name</Unknown>
  const about: Record<Alert['kind'], [ReactNode, ReactNode]> = {
    credential_expiry: [name, <>{a.credential_kind && kinds[a.credential_kind]} {a.credential_name ? <>“<Foreign>{a.credential_name}</Foreign>”</> : 'without a name'}</>],
    certificate_expiry: [<>Keyphoenix’s own certificate for {name}</>, 'Without a valid one, Keyphoenix can no longer read this connection.'],
    scan_problem: [<>Scans of {name} have a problem</>, a.detail],
    delivery_problem: [<>Alerts to {name} do not arrive</>, a.detail],
  }
  const [title, text] = about[a.kind]
  return (
    <li>
      {a.resolved_at ? <p className="countdown"><strong>Resolved</strong> {date(a.resolved_at)}</p> : <Countdown alert={a} />}
      <div>
        <h3>{a.kind !== 'credential_expiry' && a.connection_id ? <Link to={`/connections/${a.connection_id}`}>{title}</Link> : title}</h3>
        <p>{text}</p>
        {a.kind === 'credential_expiry' && !a.critical && !a.resolved_at && Date.parse(a.expires_at!) <= Date.now() && <p>It had already expired when Keyphoenix first saw it.</p>}
        {a.newer_exists && !a.resolved_at && (
          <p>{a.credential_kind === 'saml_signing_certificate' ? 'A newer one exists, but this one may still be signing.' : 'A newer one exists. Keyphoenix cannot tell whether the application uses it.'}</p>
        )}
        <p className="under note">
          {a.demonstration && <DemoLabel />}
          {a.resolution ? <span>{endings[a.resolution]}</span> : <span>Raised {date(a.opened_at)}</span>}
          {!a.resolved_at && a.escalations > 0 && <span>Escalated {a.escalations === 1 ? 'once' : `${a.escalations} times`}</span>}
          {a.acknowledged_at && <span>{a.acknowledged_by} took this on {date(a.acknowledged_at)}</span>}
        </p>
        <Problem>{error}</Problem>
      </div>
      {may && !a.resolved_at && !a.acknowledged_at && (
        <button disabled={busy} title="Stops escalation until the next threshold" onClick={() => void run(async () => { await api('POST', `/alerts/${a.id}/acknowledgement`); await onDone() })}>
          {busy ? 'Saving…' : 'I’ll take this'}
        </button>
      )}
    </li>
  )
}

const statusTone: Record<AlertMessage['status'], string> = { waiting: 'untested', sending: 'untested', sent: 'connected', failed: 'failed' }

function MessageStatus({ message: m }: { message: AlertMessage }) {
  const text = m.status === 'sent' ? 'Sent' : m.status === 'failed' ? 'Failed' : m.failures > 0 ? 'Trying again' : 'Waiting'
  return <span className={`status ${m.status !== 'failed' && m.status !== 'sent' && m.failures > 0 ? 'limited' : statusTone[m.status]}`}>{text}</span>
}

function Messages() {
  const [limit, setLimit] = useState(10)
  const { data, error } = useLoad<{ messages: AlertMessage[] }>(`/alerts/messages?limit=${limit}`)
  if (!data) return <Problem>{error}</Problem>
  return (
    <section>
      <h2>Messages sent</h2>
      {data.messages.length === 0 ? <p>None yet.</p> : (
        <div className="scroll">
          <table>
            <thead><tr><th scope="col">When</th><th scope="col">Channel</th><th scope="col">About</th><th scope="col">Result</th></tr></thead>
            <tbody>
              {data.messages.map((m) => (
                <tr key={m.id}>
                  <td className="nowrap">{dateTime(m.finished_at ?? m.created_at)}</td>
                  <td>{m.channel_name}</td>
                  <td className="nowrap">{m.kind === 'test' ? 'Test' : `${m.alerts} ${m.alerts === 1 ? 'alert' : 'alerts'}${m.escalated ? `, ${m.escalated} escalated` : ''}`}</td>
                  <td>
                    <MessageStatus message={m} />
                    {m.problem && m.status !== 'sent' && <p className="note">{m.problem}{m.next_attempt_at && ` Next attempt ${dateTime(m.next_attempt_at)}.`}</p>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data.messages.length === limit && limit < 200 && <button onClick={() => setLimit(Math.min(200, limit * 4))}>Show more</button>}
    </section>
  )
}

const hours = (n: number) => (n === 168 ? 'Every week' : n === 24 ? 'Every day' : n % 24 === 0 ? `Every ${n / 24} days` : n === 1 ? 'Every hour' : `Every ${n} hours`)

function Select({ label, name, help, options, value }: { label: string; name: string; help?: string; options: [number, string][]; value: number }) {
  return (
    <div className="field">
      <label htmlFor={name}>{label}</label>
      <select id={name} name={name} defaultValue={value} aria-describedby={help ? name + '-help' : undefined}>{options.map(([v, text]) => <option key={v} value={v}>{text}</option>)}</select>
      {help && <p id={name + '-help'} className="help">{help}</p>}
    </div>
  )
}

const withValue = (list: number[], value: number) => [...new Set([...list, value])].sort((a, b) => a - b)
const parseDays = (text: string) => text.split(/[\s,;]+/).filter(Boolean).map(Number)

export function AlertSettingsPage() {
  const { data, setData, error } = useLoad<AlertOverview>('/alerts/settings')
  const manage = useCan('alerts.manage')
  const [saved, setSaved] = useState(false)
  const [days, setDays] = useState<string>()
  if (!manage) return <><h1>Alert settings</h1><p>Only an administrator can change these. <Link to="/alerts">Go to alerts</Link></p></>
  const text = days ?? data?.thresholds.join(', ') ?? ''
  const valid = [...new Set(parseDays(text).filter((n) => Number.isInteger(n) && n > 0))].sort((a, b) => b - a)
  return (
    <>
      <header className="page">
        <div>
          <p className="under"><Link to="/alerts">Alerts</Link></p>
          <h1>Alert settings</h1>
        </div>
      </header>
      <Problem>{error}</Problem>
      {data && <Channels mailReady={data.mail_ready} />}
      {data && (
        <section>
          <h2>When to look and when to warn</h2>
          <Form submit="Save changes" busyLabel="Saving…" onSubmit={async (v) => {
            setSaved(false)
            const body: AlertSettings = { thresholds: parseDays(v.thresholds ?? ''), critical_days: Number(v.critical_days), escalate_hours: Number(v.escalate_hours), scan_hours: Number(v.scan_hours) }
            setData(await api<AlertOverview>('PUT', '/alerts/settings', body))
            setDays(undefined)
            setSaved(true)
          }}>
            <Input label="Warn this many days before expiry" name="thresholds" required value={text} onChange={(e) => { setDays(e.target.value); setSaved(false) }} pattern="[0-9\s,;]+" help="Separate the numbers with commas. Expiry itself always raises an alert." />
            <Select key={valid.join()} label="Critical from" name="critical_days" value={valid.includes(data.critical_days) ? data.critical_days : 0}
              options={[...valid.map((n) => [n, `${n} ${n === 1 ? 'day' : 'days'} before`] as [number, string]), [0, 'Only once expired']]} />
            <Select label="Repeat critical alerts" name="escalate_hours" value={data.escalate_hours} help="Until someone takes the alert on, or the credential is gone."
              options={withValue([6, 12, 24, 48, 168], data.escalate_hours).map((n) => [n, hours(n)])} />
            <Select label="Scan every connection" name="scan_hours" value={data.scan_hours} help="An alert is only as current as the last scan."
              options={withValue([0, 6, 12, 24, 168], data.scan_hours).map((n) => [n, n === 0 ? 'Never. I start scans myself' : hours(n)])} />
          </Form>
          {saved && <p className="done" role="status">Saved. This applies within a minute.</p>}
        </section>
      )}
    </>
  )
}

const receives: Record<Channel['receives'], string> = { all: 'All alerts', escalations: 'Only escalations' }

function Channels({ mailReady }: { mailReady: boolean }) {
  const { data, error, reload } = useLoad<{ channels: Channel[] }>('/alerts/channels')
  const [adding, setAdding] = useState(false)
  const [secret, setSecret] = useState('')
  const [copied, setCopied] = useState('')
  const [kind, setKind] = useState<Channel['kind']>()
  const chosen = kind ?? (mailReady ? 'email' : 'webhook')
  return (
    <section>
      <h2>Where alerts go</h2>
      <Problem>{error}</Problem>
      {data?.channels.length === 0 && !adding && <p>Nowhere yet. Alerts appear only on the Alerts page.</p>}
      {data && data.channels.length > 0 && <ul className="rows">{data.channels.map((c) => <ChannelRow key={c.id} channel={c} onDone={reload} />)}</ul>}
      {secret && (
        <div className="secret" role="status">
          <h3>Copy the signing secret now</h3>
          <p>The receiver uses it to check that a message comes from Keyphoenix, with any library for <a href="https://www.standardwebhooks.com" target="_blank" rel="noreferrer">Standard Webhooks</a>. It is not shown again.</p>
          <code>{secret}</code>
          <div className="actions">
            <button className="primary" onClick={() => navigator.clipboard.writeText(secret).then(() => setCopied('Copied.'), (e) => setCopied(message(e)))}>Copy secret</button>
            <button onClick={() => { setSecret(''); setCopied('') }}>I have saved it</button>
            <span>{copied}</span>
          </div>
        </div>
      )}
      {!adding ? <button className={data?.channels.length === 0 ? 'primary' : ''} onClick={() => setAdding(true)}>Add email or webhook</button> : (
        <Form submit="Add channel" busyLabel="Adding…" secondary={<button type="button" onClick={() => setAdding(false)}>Cancel</button>}
          onSubmit={async (v) => {
            const out = await api<{ signing_secret?: string }>('POST', '/alerts/channels', { ...v, kind: chosen })
            setAdding(false)
            setSecret(out.signing_secret ?? '')
            await reload()
          }}>
          <fieldset className="field">
            <legend>Send by</legend>
            {(['email', 'webhook'] as const).map((k) => (
              <div className="check" key={k}>
                <label><input type="radio" checked={chosen === k} disabled={k === 'email' && !mailReady} onChange={() => setKind(k)} /> {k === 'email' ? 'Email' : 'Webhook'}</label>
              </div>
            ))}
            {!mailReady && <p className="help">Email is unavailable: whoever runs Keyphoenix has to set <code>KEYPHOENIX_SMTP_ADDRESS</code> and <code>KEYPHOENIX_SMTP_FROM</code> first.</p>}
          </fieldset>
          <Input label="Name" name="name" required maxLength={100} help="For example, the team that reads it." />
          {chosen === 'email'
            ? <Input key="email" label="Email address" name="address" type="email" required autoComplete="off" />
            : <Input key="webhook" label="Address" name="address" type="url" required autoComplete="off" spellCheck={false} placeholder="https://" help="Keyphoenix stores it encrypted and shows only the host afterwards." />}
          <div className="field">
            <label htmlFor="receives">Receives</label>
            <select id="receives" name="receives">{Object.entries(receives).map(([v, text]) => <option key={v} value={v}>{text}</option>)}</select>
            <p className="help">Escalations are critical alerts that nobody took on, and credentials that expired.</p>
          </div>
        </Form>
      )}
    </section>
  )
}

function ChannelRow({ channel: c, onDone }: { channel: Channel; onDone: () => Promise<void> }) {
  const { busy, error, run } = useAction()
  const [test, setTest] = useState<AlertMessage>()
  const [removing, setRemoving] = useState(false)
  const pending = test?.status === 'waiting' || test?.status === 'sending'
  useEffect(() => {
    if (!pending) return
    const timer = setInterval(() => void api<{ messages: AlertMessage[] }>('GET', '/alerts/messages?limit=50')
      .then((r) => setTest((old) => r.messages.find((m) => m.id === old?.id) ?? old), () => {}), 1500)
    return () => clearInterval(timer)
  }, [pending])
  const update = (change: Partial<Channel>) => run(async () => {
    const { name, receives, enabled } = { ...c, ...change }
    await api('PUT', `/alerts/channels/${c.id}`, { name, receives, enabled })
    await onDone()
  })
  return (
    <li>
      <strong>{c.name}</strong>
      <span>{c.kind === 'email' ? c.label : `Webhook at ${c.label}`}</span>
      <select aria-label={`What ${c.name} receives`} value={c.receives} disabled={busy} className="auto" onChange={(e) => void update({ receives: e.target.value as Channel['receives'] })}>
        {Object.entries(receives).map(([v, text]) => <option key={v} value={v}>{text}</option>)}
      </select>
      {!c.enabled && <span className="unknown">Turned off</span>}
      <div className="actions when">
        <button disabled={busy || pending} onClick={() => void run(async () => setTest(await api<AlertMessage>('POST', `/alerts/channels/${c.id}/tests`)))}>{pending ? 'Sending…' : 'Send test'}</button>
        <button disabled={busy} onClick={() => void update({ enabled: !c.enabled })}>{c.enabled ? 'Turn off' : 'Turn on'}</button>
        <button onClick={() => setRemoving(true)}>Remove</button>
      </div>
      {test?.status === 'sent' && <p className="done" role="status">{c.kind === 'email' ? 'The mail server accepted the test message. Check that it arrived.' : 'The receiver accepted the test message.'}</p>}
      <Problem>{error || (test?.status === 'failed' && test.problem)}</Problem>
      <Confirm open={removing} title={`Remove ${c.name}?`} action="Remove channel" busyLabel="Removing…" onClose={() => setRemoving(false)}
        onConfirm={async () => { await api('DELETE', `/alerts/channels/${c.id}`); await onDone() }}>
        <p>It gets no more alerts. The history of what it was sent stays.</p>
      </Confirm>
    </li>
  )
}
