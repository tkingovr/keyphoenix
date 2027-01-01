import { useEffect, useId, useState, type ReactNode } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import { download, type Credential, type CredentialDetail, type CredentialPage, type Kind, type RiskLevel } from './api'
import { DemoLabel } from './connections'
import { Lifetime, daysLeft } from './lifetime'
import { Foreign, Unknown } from './text'
import { Problem, date, dateTime, useAction, useLoad } from './ui'

export const kinds: Record<Kind, string> = {
  client_secret: 'Client secret', certificate: 'Certificate', saml_signing_certificate: 'SAML signing certificate',
  stored_secret: 'Stored secret', key: 'Key',
}
const levels: Record<RiskLevel, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' }
const renewals: Record<Credential['renewal_status'], string> = { none_seen: 'None seen', longer_exists: 'Later one exists' }

const choices: [string, string, Record<string, string>][] = [
  ['kind', 'Type', { '': 'All types', ...kinds }],
  ['expiry', 'Expiry', {
    '': 'Any time', expired: 'Expired', within_7_days: 'Within 7 days', within_30_days: 'Within 30 days', within_90_days: 'Within 90 days', later: 'Later', unknown: 'Unknown',
  }],
  ['risk', 'Risk', { '': 'Any risk', ...levels }],
  ['owner', 'Owner', { '': 'Any', any: 'Has an owner', none: 'No owner' }],
  ['renewal_status', 'Renewal', { '': 'Any', ...renewals }],
  ['presence', 'At the provider', { '': 'Still there', missing: 'No longer there', all: 'Both' }],
]

const columns: [string, string][] = [
  ['application', 'Application or vault'], ['expires_at', 'Expires'], ['risk', 'Risk'], ['kind', 'Type'], ['owner', 'Owner'], ['renewal_status', 'Renewal'],
]

const pageSize = 50

/** The filters live in the address, so that a filtered list can be shared and Back works. */
export function Credentials() {
  const [params, setParams] = useSearchParams()
  const { data, error, loading } = useLoad<CredentialPage>(`/credentials?${withPage(params)}`)
  const save = useAction()
  const page = Math.max(1, Number(params.get('page')) || 1)
  const change = (changes: Record<string, string>, replace = false) => setParams((old) => {
    const next = new URLSearchParams(old)
    next.delete('page')
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v)
      else next.delete(k)
    }
    return next
  }, { replace })
  const filters = new URLSearchParams(params)
  filters.delete('page')
  const filtered = [...filters.keys()].some((k) => k !== 'sort')
  const sort = params.get('sort') || 'expires_at'
  const s = data?.summary

  const quick: [string, number, Record<string, string>][] = s ? [
    ['All', s.present, {}], ['Expired', s.expired, { expiry: 'expired' }], ['Within 30 days', s.within_30_days, { expiry: 'within_30_days' }],
    ['No owner', s.without_owner, { owner: 'none' }], ...(s.missing ? [['No longer there', s.missing, { presence: 'missing' }] as [string, number, Record<string, string>]] : []),
  ] : []
  const isQuick = (q: Record<string, string>) => {
    const given = [...filters].filter(([k]) => k !== 'sort')
    return given.length === Object.keys(q).length && given.every(([k, v]) => q[k] === v)
  }

  return (
    <div className="wide">
      <header className="page">
        <div>
          <h1>Credentials</h1>
          {data?.credentials.some((c) => c.provider.demonstration) && <p className="under"><DemoLabel /></p>}
        </div>
      </header>
      {s && s.present + s.missing === 0 ? (
        <section className="empty">
          <h2>No credentials yet</h2>
          <p>Credentials appear here after a scan. Open a connection and select Scan now.</p>
          <Link className="button primary" to="/">Go to connections</Link>
        </section>
      ) : (
        <>
          {s && (
            <ul className="quick" aria-label="Quick filters">
              {quick.map(([label, n, q]) => (
                <li key={label}>
                  <button aria-pressed={isQuick(q)} onClick={() => setParams({ ...q, ...(params.get('sort') ? { sort: sort } : {}) })}><strong>{n}</strong> {label}</button>
                </li>
              ))}
            </ul>
          )}
          <search className="filters">
            <Search value={params.get('q') ?? ''} onChange={(q) => change({ q }, true)} />
            {choices.map(([name, label, options]) => <Choice key={name} label={label} options={options} value={params.get(name) ?? ''} onChange={(v) => change({ [name]: v })} />)}
          </search>
          <Problem>{error || save.error}</Problem>
          {data && !error && (
            <>
              <div className="found">
                <p role="status">{data.total === 1 ? '1 credential' : `${data.total} credentials`}{filtered && ' found'}</p>
                {filtered && <button className="plain" onClick={() => setParams(params.get('sort') ? { sort } : {})}>Clear filters</button>}
                {data.total > 0 && (
                  <div className="actions">
                    {['csv', 'json'].map((format) => (
                      <button key={format} disabled={save.busy} onClick={() => void save.run(() => download(`/credentials/export?${new URLSearchParams([...filters, ['format', format]])}`))}>
                        Export {format.toUpperCase()}
                      </button>
                    ))}
                  </div>
                )}
              </div>
              {data.total === 0 ? <p>Nothing matches these filters.</p> : (
                <div className="scroll" role="region" aria-label="Credentials" tabIndex={0} aria-busy={loading}>
                  <table className="inventory">
                    <thead>
                      <tr>{columns.map(([key, label]) => {
                        const direction = sort === key ? 'ascending' : sort === '-' + key ? 'descending' : undefined
                        // The first click on risk shows the worst first.
                        const next = direction === 'ascending' ? '-' + key : direction === 'descending' ? key : key === 'risk' ? '-risk' : key
                        return <th key={key} scope="col" aria-sort={direction}><button className={`sort ${direction ?? ''}`} onClick={() => change({ sort: next })}>{label}</button></th>
                      })}</tr>
                    </thead>
                    <tbody>{data.credentials.map((c) => <Row key={c.id} c={c} />)}</tbody>
                  </table>
                </div>
              )}
              {(data.total > pageSize || page > 1) && (
                <nav className="pages" aria-label="Pages">
                  <button disabled={page <= 1} onClick={() => change({ page: page > 2 ? String(page - 1) : '' })}>Previous</button>
                  <span>Page {page} of {Math.max(1, Math.ceil(data.total / pageSize))}</span>
                  <button disabled={page * pageSize >= data.total} onClick={() => change({ page: String(page + 1) })}>Next</button>
                </nav>
              )}
            </>
          )}
        </>
      )}
    </div>
  )
}

function withPage(params: URLSearchParams) {
  const q = new URLSearchParams(params)
  const page = Math.max(1, Number(q.get('page')) || 1)
  q.delete('page')
  q.set('limit', String(pageSize))
  q.set('offset', String(Math.floor(page - 1) * pageSize))
  return q
}

function Search({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const id = useId()
  const [text, setText] = useState(value)
  const [sent, setSent] = useState(value)
  if (value !== sent) { // the address changed some other way, such as Back
    setSent(value)
    setText(value)
  }
  useEffect(() => {
    const q = text.trim()
    if (q === sent) return
    const timer = setTimeout(() => { setSent(q); onChange(q) }, 300)
    return () => clearTimeout(timer)
  })
  return (
    <div className="field search">
      <label htmlFor={id}>Search</label>
      <input id={id} type="search" maxLength={200} value={text} onChange={(e) => setText(e.target.value)} placeholder="Name, owner, ID or thumbprint" autoComplete="off" spellCheck={false} />
    </div>
  )
}

function Choice({ label, options, value, onChange }: { label: string; options: Record<string, string>; value: string; onChange: (v: string) => void }) {
  const id = useId()
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>{Object.entries(options).map(([v, text]) => <option key={v} value={v}>{text}</option>)}</select>
    </div>
  )
}

function Row({ c }: { c: Credential }) {
  const [first, ...more] = c.owners
  return (
    <tr className={c.missing_since ? 'gone' : ''}>
      <th scope="row">
        <Link to={`/credentials/${c.id}`}>{c.application.name ? <Foreign>{c.application.name}</Foreign> : 'Unnamed application'}</Link>
        {c.name && <small><Foreign>{c.name}</Foreign></small>}
      </th>
      <td><Expiry c={c} /></td>
      <td>{c.missing_since ? <small>No longer there</small> : <Risk level={c.risk?.level} />}</td>
      <td>{kinds[c.kind]}{c.signing !== null && <small>{c.signing ? 'Signs now' : 'Does not sign now'}</small>}</td>
      <td>{first ? <><OwnerName owner={first} />{more.length > 0 && <small>and {more.length} more</small>}</> : 'No owner'}</td>
      <td>{renewals[c.renewal_status]}</td>
    </tr>
  )
}

function OwnerName({ owner: o }: { owner: Credential['owners'][number] }) {
  const known = o.name ?? o.contact
  if (known) return <Foreign>{known}</Foreign>
  return <><Unknown>Name unknown</Unknown>{o.external_id && <small className="id"><Foreign>{o.external_id}</Foreign></small>}</>
}

function Expiry({ c }: { c: Credential }) {
  if (!c.expires_at) return <Unknown />
  const left = daysLeft(c.expires_at)
  return <><span className={c.missing_since || c.signing === false || left > 30 ? '' : 'urgent'}>{left <= 0 ? 'Expired' : left === 1 ? '1 day left' : `${left} days left`}</span><small>{date(c.expires_at)}</small></>
}

function Risk({ level }: { level?: RiskLevel }) {
  return level ? <span className={`risk ${level}`}>{levels[level]}</span> : null
}

const methods: Record<string, string> = { create: 'Create a replacement', rotate: 'Switch to it', revoke: 'Remove the old one' }
const support: Record<string, string> = { supported: 'Keyphoenix can do this', partial: 'Keyphoenix can partly do this', guided: 'You do this with instructions', unavailable: 'Not available in Keyphoenix' }
const dependencyKinds: Record<string, string> = {
  application: 'Application', service_principal: 'Enterprise application', owner: 'Person', business_service: 'Business service', secret_location: 'Place where the secret is stored', other: 'Other',
}

export function CredentialPageView() {
  const { id } = useParams()
  const { data: c, error } = useLoad<CredentialDetail>(`/credentials/${id}`)
  if (error) return <><Problem>{error}</Problem><p><Link to="/credentials">Go to credentials</Link></p></>
  if (!c) return null
  const app = c.application
  const vault = app.kind === 'vault'
  return (
    <>
      <header className="page">
        <div>
          <p className="up"><Link to="/credentials">Credentials</Link></p>
          <h1>{app.name ? <Foreign>{app.name}</Foreign> : 'Unnamed application'}</h1>
          <p className="under"><span>{kinds[c.kind]}{c.name && <>: <Foreign>{c.name}</Foreign></>}</span>{c.provider.demonstration && <DemoLabel />}</p>
        </div>
      </header>

      {c.missing_since && <p className="notice">A scan on {date(c.missing_since)} no longer found this credential. What follows is what Keyphoenix last knew.</p>}

      <section>
        <h2>Expiry</h2>
        {c.expires_at && c.valid_from ? <Lifetime from={c.valid_from} until={c.expires_at} start="Valid from" />
          : c.expires_at ? <p><Expiry c={c} /></p> : <p>The provider does not say when this credential expires.</p>}
        {c.signing !== null && <p>{c.signing ? 'This certificate signs sign-ins now.' : 'This certificate does not sign sign-ins now.'}</p>}
      </section>

      {c.risk && (
        <section>
          <h2>Risk</h2>
          <Risk level={c.risk.level} />
          {c.risk.reasons.length > 0 ? <ul className="plain-list">{c.risk.reasons.map((r) => <li key={r.code}>{r.text}</li>)}</ul> : <p>None of Keyphoenix’s risk rules apply.</p>}
        </section>
      )}

      <section>
        <h2>Owners</h2>
        {c.owners.length === 0 ? <p>{vault ? 'The provider does not say who owns what is in a vault.' : 'No owner is listed for this application.'}</p> : (
          <ul className="plain-list">{c.owners.map((o, i) => <li key={i}><OwnerName owner={o} />{o.name && o.contact && <small><Foreign>{o.contact}</Foreign></small>}{o.origin === 'manual' && <small>Added by a person in Keyphoenix</small>}</li>)}</ul>
        )}
      </section>

      <section>
        <h2>What relies on it</h2>
        {c.dependencies.length === 0 ? <p>Nothing is known. That does not mean that nothing relies on it.</p> : (
          <ul className="facts">
            {c.dependencies.map((d, i) => (
              <li key={i}>
                <span className={`outcome ${d.status === 'confirmed' ? 'passed' : 'skipped'}`}>{d.status === 'confirmed' ? 'Confirmed' : 'Inferred'}</span>
                <div><h3><Foreign>{d.name}</Foreign></h3><p>{dependencyKinds[d.kind] ?? d.kind}. <Foreign>{d.evidence}</Foreign></p></div>
              </li>
            ))}
          </ul>
        )}
        {c.dependencies.some((d) => d.status === 'inferred') && <p className="lead">An inferred link is a guess from the evidence shown. Nobody has confirmed it.</p>}
      </section>

      <section>
        <h2>Renewal</h2>
        <p>{c.renewal_status === 'longer_exists'
          ? 'The application has another credential of this type that expires later. Keyphoenix cannot tell whether it replaces this one.'
          : vault ? 'Keyphoenix cannot tell. What a vault holds is unrelated, so a later expiry date there is no sign of a renewal.'
            : 'Keyphoenix sees no sign of a renewal.'}</p>
        <ul className="facts">
          {c.renewal_methods.map((m) => (
            <li key={m.capability}><span>{methods[m.capability]}</span><div><p>{support[m.level]}.{m.reason && ` ${m.reason}`}</p></div></li>
          ))}
        </ul>
      </section>

      {c.siblings.length > 0 && (
        <section>
          <h2>{vault ? 'Also in this vault' : 'Other credentials of this application'}</h2>
          <ul className="rows">
            {c.siblings.map((x) => (
              <li key={x.id}>
                <Link to={`/credentials/${x.id}`}>{x.name ? <Foreign>{x.name}</Foreign> : kinds[x.kind]}</Link>
                {x.name && <span>{kinds[x.kind]}</span>}
                {x.signing && <span>Signs now</span>}
                <span className="when">{x.missing_since ? 'No longer there' : x.expires_at ? `${daysLeft(x.expires_at) <= 0 ? 'Expired' : 'Expires'} ${date(x.expires_at)}` : 'Expiry unknown'}</span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section>
        <h2>Record</h2>
        <dl className="record">
          <Fact name={vault ? 'Provider' : 'Identity provider'}>{c.provider.name}</Fact>
          <Fact name="Connection"><Link to={`/connections/${c.provider.connection_id}`}>{c.provider.connection}</Link></Fact>
          <Fact name="Environment">{c.environment && <Foreign>{c.environment}</Foreign>}</Fact>
          <Fact name={vault ? 'Kept in' : 'Application type'}>{vault ? 'Key vault' : app.kind === 'app_registration' ? 'App registration' : 'Enterprise application'}{app.managed_by_vendor && ', registered by its vendor'}</Fact>
          {vault ? <Fact name="Vault address" id><Foreign>{app.external_id}</Foreign></Fact>
            : <Fact name="Client ID" id>{app.client_id && <Foreign>{app.client_id}</Foreign>}</Fact>}
          <Fact name="Credential ID" id><Foreign>{c.external_id}</Foreign></Fact>
          {(c.kind === 'certificate' || c.kind === 'saml_signing_certificate') && <Fact name="Thumbprint" id>{c.thumbprint && <Foreign>{c.thumbprint.match(/.{1,4}/gu)!.join(' ')}</Foreign>}</Fact>}
          <Fact name="Created"><Unknown>Not recorded</Unknown></Fact>
          <Fact name="Valid from">{c.valid_from && dateTime(c.valid_from)}</Fact>
          <Fact name="Expires">{c.expires_at && dateTime(c.expires_at)}</Fact>
          <Fact name="First seen">{dateTime(c.first_seen_at)}</Fact>
          <Fact name="Last seen">{dateTime(c.last_seen_at)}</Fact>
          <Fact name="Evidence"><Foreign>{c.source_call}</Foreign></Fact>
        </dl>
      </section>
    </>
  )
}

function Fact({ name, id, children }: { name: string; id?: boolean; children: ReactNode }) {
  return <div><dt>{name}</dt><dd className={id ? 'id' : ''}>{children || <Unknown />}</dd></div>
}
