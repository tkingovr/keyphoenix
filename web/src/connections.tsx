import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router'
import { api, type Certificate, type Check, type CheckRun, type Connection, type Connector, type Outcome } from './api'
import { Lifetime } from './lifetime'
import { Scans } from './scans'
import { useCan } from './session'
import { Confirm, Form, Input, Problem, date, dateTime, useAction, useLoad } from './ui'

const statusText = { connected: 'Connected', limited: 'Connected with limits', failed: 'Not ready' }

function Status({ run }: { run: CheckRun | null }) {
  return <span className={`status ${run?.status ?? 'untested'}`}>{run ? statusText[run.status] : 'Not tested yet'}</span>
}

export function DemoLabel() {
  return <span className="demo">Made-up data</span>
}

export function Connections() {
  const { data, error } = useLoad<{ connections: Connection[] }>('/connections')
  const manage = useCan('connections.manage')
  const list = data?.connections
  return (
    <>
      <header className="page">
        <h1>Connections</h1>
        {manage && list && list.length > 0 && <Link className="button primary" to="/connections/new">Add connection</Link>}
      </header>
      <Problem>{error}</Problem>
      {list?.length === 0 && (
        <section className="empty">
          <h2>Connect your first provider</h2>
          <p>Keyphoenix reads Microsoft Entra ID, Okta or Azure Key Vault to find secrets and certificates before they expire. It asks for read access only and changes nothing there.</p>
          {manage
            ? <div className="actions"><Link className="button primary" to="/connections/new">Add connection</Link></div>
            : <p>An administrator has to add the first connection.</p>}
        </section>
      )}
      {list && list.length > 0 && (
        <ul className="rows">
          {list.map((c) => (
            <li key={c.id}>
              <Link to={`/connections/${c.id}`}>{c.name}</Link>
              {c.demonstration && <DemoLabel />}
              <Status run={c.last_check} />
              <span className="when">{c.last_check ? `Tested ${dateTime(c.last_check.ran_at)}` : `Added ${date(c.created_at)}`}</span>
            </li>
          ))}
        </ul>
      )}
    </>
  )
}

export function NewConnection() {
  const { data, error } = useLoad<{ connectors: Connector[] }>('/connectors')
  const [chosen, setChosen] = useState('entra')
  const navigate = useNavigate()
  const connector = data?.connectors.find((c) => c.id === chosen)
  const save = async (values: Record<string, string>) => {
    const { name, ...config } = values
    const c = await api<Connection>('POST', '/connections', { connector: chosen, name, config })
    navigate(`/connections/${c.id}`)
  }
  return (
    <>
      <header className="page"><h1>Add a connection</h1></header>
      <Problem>{error}</Problem>
      {data && (
        <fieldset className="choice">
          <legend>What do you want to connect?</legend>
          {data.connectors.map((c) => (
            <label key={c.id}>
              <input type="radio" name="connector" checked={c.id === chosen} onChange={() => setChosen(c.id)} />
              <span><strong>{c.name}</strong>{c.description}</span>
            </label>
          ))}
        </fieldset>
      )}
      {connector && (
        <Form key={connector.id} submit="Add connection" busyLabel="Adding…" onSubmit={save} secondary={<Link className="button" to="/">Cancel</Link>}>
          {connector.id === 'entra' && (
            <p className="lead">
              First, <a href="https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade" target="_blank" rel="noreferrer">register an application in the Entra admin center</a> for
              Keyphoenix. Keep the default options and do not create a client secret.
            </p>
          )}
          {connector.id === 'okta' && (
            <p className="lead">
              First, open Applications in the Okta Admin Console and create an app integration of the type <em>API Services</em>, only for Keyphoenix.
              You need a super administrator for the setup.
            </p>
          )}
          {connector.id === 'azure_key_vault' && (
            <p className="lead">
              First, <a href="https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade" target="_blank" rel="noreferrer">register an application in the Entra admin center</a>, only
              for this connection. Do not create a client secret. To give it a role later, you need an owner or user access administrator of the Azure subscription.
            </p>
          )}
          <Input label="Name" name="name" required maxLength={100} defaultValue={connector.demonstration ? 'Demonstration' : ''} help="How this connection appears in Keyphoenix." />
          <Settings connector={connector} />
        </Form>
      )}
    </>
  )
}

function Settings({ connector, values }: { connector: Connector; values?: Record<string, string> }) {
  return connector.fields.map((f) => f.format === 'boolean'
    ? (
      <div className="field check" key={f.key}>
        <label><input type="checkbox" name={f.key} value="true" defaultChecked={values?.[f.key] === 'true'} /> {f.label}</label>
        <p className="help">{f.help}</p>
      </div>
    )
    : <Input key={f.key} label={f.label} help={values && f.fixed ? 'This cannot change. Add a new connection for another one.' : f.help} readOnly={!!values && f.fixed} name={f.key} required={f.required} placeholder={f.example} defaultValue={values?.[f.key]} autoComplete="off" spellCheck={false} className="id" />)
}

export function ConnectionPage() {
  const { id } = useParams()
  const path = `/connections/${id}`
  const { data: c, setData, error, reload } = useLoad<Connection>(path)
  const connectors = useLoad<{ connectors: Connector[] }>('/connectors')
  const connector = connectors.data?.connectors.find((x) => x.id === c?.connector)
  const manage = useCan('connections.manage')
  const canTest = useCan('connections.test')
  const test = useAction()
  const [editing, setEditing] = useState(false)
  const [removing, setRemoving] = useState(false)
  const navigate = useNavigate()

  if (error && !c) return <Problem>{error}</Problem>
  if (!c || !connector) return null
  const active = c.certificates.find((x) => x.state === 'active')
  const pending = c.certificates.find((x) => x.state === 'pending')
  const works = c.last_check && c.last_check.status !== 'failed'
  const runTest = () => test.run(async () => {
    await api('POST', `${path}/checks`)
    await reload()
  })
  const testButton = canTest && (
    <button className="primary" disabled={test.busy} onClick={() => void runTest()}>{test.busy ? 'Testing…' : 'Test connection'}</button>
  )

  return (
    <>
      <header className="page">
        <div>
          <h1>{c.name}</h1>
          <p className="under"><Status run={c.last_check} />{c.demonstration && <DemoLabel />}</p>
        </div>
        {works && testButton}
      </header>

      {active && !works && (
        <section>
          <h2>Finish the setup in {connector.id === 'azure_key_vault' ? 'Entra and Azure' : providerName(connector)}</h2>
          <ol className="steps">
            {connector.id === 'okta' && <OktaSteps connection={c} certificate={active} />}
            {connector.id === 'entra' && <EntraSteps connection={c} certificate={active} />}
            {connector.id === 'azure_key_vault' && <KeyVaultSteps connection={c} certificate={active} />}
            <li>
              <h3>Test the connection</h3>
              <p>{connector.id === 'azure_key_vault' ? 'Azure can take several minutes' : `${providerName(connector)} can take a minute`} to apply the changes.</p>
              {testButton || <p>Ask an operator or administrator to run the test.</p>}
            </li>
          </ol>
        </section>
      )}
      {!active && !works && (
        <section>
          {connector.uses_certificate
            ? <p>Keyphoenix is still creating its certificate for this connection. Reload the page in a moment. If nothing changes, check that the Keyphoenix worker is running.</p>
            : testButton}
        </section>
      )}
      <Problem>{test.error}</Problem>

      {connector.capabilities.some((x) => x.capability === 'discovery' && (x.level === 'supported' || x.level === 'partial'))
        && <Scans path={path} container={connector.id === 'azure_key_vault' ? 'vault' : 'application'} onFinished={reload} />}

      {c.last_check && <Checks run={c.last_check} />}

      {active && works && (
        <section>
          <h2>Keyphoenix’s own {credentialName(connector)}</h2>
          <p className="lead">{connector.public_key_only
            ? `Keyphoenix signs in to ${providerName(connector)} with this key. ${providerName(connector)} sets no end date for it, so replace it by the date below.`
            : `Keyphoenix signs in to ${providerName(connector)} with this certificate. It has an expiry date too.`}</p>
          <Lifetime from={active.not_before} until={active.not_after} />
          {!connector.public_key_only && <Thumbprint value={active.thumbprint} />}
          {pending
            ? <Pending connection={c} connector={connector} pending={pending} onDone={setData} />
            : manage && <Renew path={path} onDone={setData} />}
        </section>
      )}

      {manage && (
        <section>
          <h2>Settings</h2>
          {editing ? (
            <Form submit="Save changes" busyLabel="Saving…" secondary={<button type="button" onClick={() => setEditing(false)}>Cancel</button>}
              onSubmit={async ({ name, ...config }) => {
                setData(await api<Connection>('PUT', path, { name, config }))
                setEditing(false)
              }}>
              <Input label="Name" name="name" required maxLength={100} defaultValue={c.name} />
              <Settings connector={connector} values={c.config} />
            </Form>
          ) : (
            <>
              <dl>
                <div><dt>Connector</dt><dd>{connector.name}</dd></div>
                {connector.fields.map((f) => (
                  <div key={f.key}><dt>{f.label}</dt><dd className={f.format === 'boolean' ? '' : 'id'}>{f.format === 'boolean' ? (c.config[f.key] === 'true' ? 'Yes' : 'No') : c.config[f.key]}</dd></div>
                ))}
              </dl>
              <div className="actions">
                <button onClick={() => setEditing(true)}>Edit settings</button>
                <button onClick={() => setRemoving(true)}>Remove connection</button>
              </div>
            </>
          )}
          <Confirm open={removing} title={`Remove ${c.name}?`} action="Remove connection" busyLabel="Removing…" onClose={() => setRemoving(false)}
            onConfirm={async () => { await api('DELETE', path); navigate('/') }}>
            <p>Keyphoenix deletes its key and everything it knows from this connection. The audit log stays.
              {active && ` Nothing changes in ${providerName(connector)}, so delete Keyphoenix’s application there yourself.`}</p>
          </Confirm>
        </section>
      )}
    </>
  )
}

// "Microsoft Entra ID" is too long inside a sentence. A connection to Azure Key
// Vault signs in through Entra too, and that is where its certificate goes.
const providerName = (c: Connector) => (c.id === 'entra' || c.id === 'azure_key_vault' ? 'Entra' : c.name)
const credentialName = (c: Connector) => (c.public_key_only ? 'key' : 'certificate')

type StepsProps = { connection: Connection; certificate: Certificate }

function UploadStep({ connection, certificate }: StepsProps) {
  return (
    <li>
      <h3>Upload Keyphoenix’s certificate</h3>
      <p>In the app registration, open Certificates &amp; secrets, then Certificates, and upload this file. It is public. The matching private key stays in Keyphoenix, encrypted.</p>
      <Download connection={connection} certificate={certificate} />
    </li>
  )
}

function KeyVaultSteps(props: StepsProps) {
  return (
    <>
      <UploadStep {...props} />
      <li>
        <h3>Allow reading names and dates</h3>
        <p>In the Azure portal, open the subscription, then Access control (IAM), and assign the role <em>Key Vault Reader</em> to the application. To include only some vaults, assign it on those vaults instead.</p>
        <p>Give it no other role. Keyphoenix refuses to read a vault where it could see the value of a secret or change anything.</p>
      </li>
      <li>
        <h3>Vaults with access policies</h3>
        <p>Skip this if all your vaults use Azure role-based access control. A vault with the older access policies also needs a policy for the application that allows only <em>List</em>, for keys, secrets and certificates.</p>
      </li>
    </>
  )
}

function EntraSteps(props: StepsProps) {
  return (
    <>
      <UploadStep {...props} />
      <li>
        <h3>Allow reading</h3>
        <p>Under API permissions, add the Microsoft Graph <em>application</em> permission <code>Application.Read.All</code> and grant admin consent. The test then lists optional permissions and what each one adds.</p>
      </li>
    </>
  )
}

function OktaSteps({ connection, certificate }: StepsProps) {
  const secrets = connection.config.client_credentials === 'true'
  return (
    <>
      <li>
        <h3>Add Keyphoenix’s public key</h3>
        <p>On the application’s General tab, edit Client Credentials and choose <em>Public key / Private key</em>. Save keys in Okta, add a key, and paste the contents of this file. It is public. The matching private key stays in Keyphoenix, encrypted.</p>
        <a className="button" href={certificatePath(connection, certificate)} download>Download public key</a>
      </li>
      <li>
        <h3>Allow reading</h3>
        <p>On the Okta API Scopes tab, grant <code>okta.apps.read</code>. You can also grant <code>okta.roles.read</code>, so that the test can check Keyphoenix’s role. Grant nothing that ends in <code>manage</code>.</p>
      </li>
      <li>
        <h3>Assign a role</h3>
        <p>Create a custom administrator role that allows <em>View applications and their details</em>{secrets && <> and <em>View client credentials</em></>}, for all applications. Assign it on the application’s Admin roles tab. Do not use Super Administrator.</p>
      </li>
    </>
  )
}

const certificatePath = (connection: Connection, certificate: Certificate) => `/api/v1/connections/${connection.id}/certificates/${certificate.id}`

function Download({ connection, certificate }: { connection: Connection; certificate: Certificate }) {
  return (
    <>
      <a className="button" href={certificatePath(connection, certificate)} download>Download certificate</a>
      <Thumbprint value={certificate.thumbprint} />
    </>
  )
}

function Thumbprint({ value }: { value: string }) {
  return <p className="thumbprint"><span>Thumbprint</span> <code>{value.match(/.{1,4}/g)?.join(' ')}</code></p>
}

function Renew({ path, onDone }: { path: string; onDone: (c: Connection) => void }) {
  const { busy, error, run } = useAction()
  return (
    <>
      <Problem>{error}</Problem>
      <button disabled={busy} onClick={() => void run(async () => onDone(await api<Connection>('POST', `${path}/certificates`)))}>
        {busy ? 'Creating…' : 'Create replacement'}
      </button>
    </>
  )
}

function Pending({ connection, connector, pending, onDone }: { connection: Connection; connector: Connector; pending: Certificate; onDone: (c: Connection) => void }) {
  const { busy, error, run } = useAction()
  const manage = useCan('connections.manage')
  return (
    <div className="pending">
      <h3>A replacement is ready</h3>
      <p>Add it in {providerName(connector)} next to the current one, then switch. Keyphoenix signs in with the new {credentialName(connector)} first, and keeps the current one if that fails.</p>
      {connector.public_key_only
        ? <a className="button" href={certificatePath(connection, pending)} download>Download public key</a>
        : <Download connection={connection} certificate={pending} />}
      <Problem>{error}</Problem>
      {manage && (
        <button className="primary" disabled={busy}
          onClick={() => void run(async () => onDone(await api<Connection>('POST', `/connections/${connection.id}/certificates/activate`)))}>
          {busy ? `Testing the new ${credentialName(connector)}…` : `Switch to the new ${credentialName(connector)}`}
        </button>
      )}
    </div>
  )
}

const outcomeText: Record<Outcome, string> = {
  passed: 'Works', missing_permission: 'No permission', license_required: 'Needs a license',
  attention: 'Check this', failed: 'Failed', skipped: 'Not tested',
}

function Checks({ run }: { run: CheckRun }) {
  // After a failed sign-in nothing else was tried, so show only the reason.
  const signIn = run.checks.find((c) => c.id === 'sign_in' && c.outcome === 'failed')
  const groups: [string, Check[]][] = signIn ? [['', [signIn]]] : [
    ['Needed', run.checks.filter((c) => c.required)],
    ['Optional', run.checks.filter((c) => !c.required)],
  ]
  return (
    <section>
      <h2>{signIn ? 'Why the last test failed' : 'What Keyphoenix can read'}</h2>
      <p className="lead">Tested {dateTime(run.ran_at)}. The test only reads. It changes nothing.</p>
      {groups.map(([title, checks]) => checks.length > 0 && (
        <div key={title} className="checks">
          {title && <h3>{title}</h3>}
          <ul>
            {checks.map((c) => (
              <li key={c.id}>
                <span className={`outcome ${c.outcome}`}>{outcomeText[c.outcome]}</span>
                <div>
                  <h4>{c.name}</h4>
                  <p>{c.purpose}</p>
                  {c.outcome !== 'passed' && <p className="detail">{c.detail}</p>}
                  {c.call && (
                    <details>
                      <summary>Technical details</summary>
                      {c.outcome === 'passed' && <p>{c.detail}</p>}
                      <p><code>{c.call}</code></p>
                      {c.permission && <p>Permission: <code>{c.permission}</code></p>}
                      {c.docs_url && <p><a href={c.docs_url} target="_blank" rel="noreferrer">The provider’s documentation</a></p>}
                    </details>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </section>
  )
}
