import { useEffect, useRef } from 'react'
import { Link } from 'react-router'
import { api, type Scan } from './api'
import { useCan } from './session'
import { Problem, dateTime, useAction, useLoad } from './ui'

const statusText: Record<Scan['status'], string> = {
  queued: 'Waiting to start', running: 'Scanning now', completed: 'Read everything', partial: 'Read with gaps', failed: 'Stopped early',
}
const statusTone: Record<Scan['status'], string> = {
  queued: 'untested', running: 'untested', completed: 'connected', partial: 'limited', failed: 'failed',
}

const count = (n: number, one: string) => `${n} ${n === 1 ? one : `${one}s`}`

/** Starts a scan and shows how the newest one went. */
export function Scans({ path, container, onFinished }: { path: string; container: 'application' | 'vault'; onFinished: () => Promise<void> }) {
  const { data, error, reload } = useLoad<{ scans: Scan[] }>(`${path}/scans?limit=1`)
  const canScan = useCan('scans.run')
  const start = useAction()
  const scan = data?.scans[0]
  const active = scan?.status === 'queued' || scan?.status === 'running'

  useEffect(() => {
    if (!active) return
    const timer = setInterval(() => void reload(), 2000)
    return () => clearInterval(timer)
  }, [active, reload])

  // A scan also tests the connection, so the page around this shows a new result.
  const wasActive = useRef(false)
  useEffect(() => {
    if (wasActive.current && !active) void onFinished()
    wasActive.current = active
  }, [active, onFinished])

  return (
    <section>
      <h2>Discovery</h2>
      <p className="lead">{container === 'vault' ? 'A scan reads the names and dates of what your vaults hold.' : 'A scan reads applications and their credentials into Keyphoenix.'} It changes nothing at the provider and never keeps a secret’s value.</p>
      <Problem>{error || start.error}</Problem>
      {data && !scan && <p>Not scanned yet.</p>}
      {scan && <Result scan={scan} container={container} />}
      {scan?.status === 'queued' && Date.now() - Date.parse(scan.requested_at) > 30_000 && (
        <p>This is taking unusually long to start. Other scans may be ahead of it, or the Keyphoenix worker is not running.</p>
      )}
      {canScan && data && (
        <button className="primary" disabled={start.busy || active} onClick={() => void start.run(async () => { await api('POST', `${path}/scans`); await reload() })}>
          {active ? 'Scanning…' : 'Scan now'}
        </button>
      )}
    </section>
  )
}

function Result({ scan, container }: { scan: Scan; container: string }) {
  const c = scan.counts
  const changes = [
    [c.new, 'new'], [c.changed, 'changed'], [c.returned, 'back again'], [c.missing, 'no longer there'],
  ].filter(([n]) => n).map(([n, what]) => `${n} ${what}`)
  return (
    <>
      <p className="under" role="status">
        <span className={`status ${statusTone[scan.status]}`}>{statusText[scan.status]}</span>
        {scan.finished_at && <span>{dateTime(scan.finished_at)}</span>}
      </p>
      <Problem>{scan.problem}</Problem>
      {scan.finished_at && (
        <p>Found {count(c.credentials, 'credential')} in {count(c.applications, container)}. {changes.length > 0 ? `Credentials: ${changes.join(', ')}.` : 'No credential changed since the last scan.'} <Link to="/credentials">See all credentials</Link></p>
      )}
      {scan.status === 'partial' && <p>Nothing was marked as missing, because this scan could not read everything.</p>}
      {scan.gaps.length > 0 && (
        <details>
          <summary>What could not be read ({c.gaps})</summary>
          {scan.gaps.map((g, i) => <p key={i}>{g.reason}{g.call && <> <code>{g.call}</code></>}</p>)}
          {c.gaps > scan.gaps.length && <p>And {c.gaps - scan.gaps.length} more.</p>}
        </details>
      )}
    </>
  )
}
