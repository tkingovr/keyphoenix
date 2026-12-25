const day = 86_400_000
const warnings = [90, 60, 30, 14, 7, 1]

/**
 * A certificate's life from start to expiry, with today marked. The last 90
 * days get a third of the width, because that is where the decisions are.
 */
export function Lifetime({ from, until, now = Date.now() }: { from: string; until: string; now?: number }) {
  const start = Date.parse(from)
  const end = Date.parse(until)
  const left = Math.ceil((end - now) / day)
  const position = (daysLeft: number) => {
    const total = (end - start) / day
    const close = Math.min(90, total / 2)
    const d = Math.max(0, Math.min(total, daysLeft))
    return d <= close ? 100 - (d / close) * 34 : ((total - d) / (total - close)) * 66
  }
  const at = position((end - now) / day)
  const tone = left <= 0 ? 'over' : left <= 30 ? 'soon' : 'fine'
  const text = left <= 0 ? 'Expired' : left === 1 ? '1 day left' : `${left} days left`
  return (
    <div className={`lifetime ${tone}`}>
      <p className="left"><strong>{text}</strong> <span>until {new Date(end).toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })}</span></p>
      <div className="rail" aria-hidden="true">
        <span className="spent" style={{ width: `${at}%` }} />
        {warnings.map((d) => <span key={d} className="tick" style={{ left: `${position(d)}%` }} />)}
        <span className="today" style={{ left: `${at}%` }} />
      </div>
      <div className="scale" aria-hidden="true">
        <span style={{ left: 0 }}>Created</span>
        {[90, 30].map((d) => <span key={d} className="mid" style={{ left: `${position(d)}%` }}>{d} days</span>)}
        <span className="end">Expires</span>
      </div>
    </div>
  )
}
