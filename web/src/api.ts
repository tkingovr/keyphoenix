export type Role = 'viewer' | 'operator' | 'approver' | 'admin'
export type User = { id: string; username: string; display_name: string; role: Role; disabled: boolean; created_at: string }
export type Session = { user: User; permissions: string[] }
export type Token = { id: string; name: string; permissions: string[]; created_at: string; expires_at: string; last_used_at: string | null }
export type Field = { key: string; label: string; help: string; format: 'guid' | 'boolean'; required: boolean; fixed: boolean }
export type Capability = { kind: string; capability: string; level: 'supported' | 'partial' | 'guided' | 'unavailable'; reason?: string }
export type Connector = { id: string; name: string; description: string; demonstration: boolean; uses_certificate: boolean; fields: Field[]; capabilities: Capability[] }
export type Certificate = { id: string; state: 'active' | 'pending'; thumbprint: string; not_before: string; not_after: string }
export type Outcome = 'passed' | 'missing_permission' | 'license_required' | 'attention' | 'failed' | 'skipped'
export type Check = {
  id: string; name: string; purpose: string; call?: string; permission?: string
  required: boolean; outcome: Outcome; detail: string; docs_url?: string
}
export type CheckRun = { ran_at: string; status: 'connected' | 'limited' | 'failed'; checks: Check[] }
export type Connection = {
  id: string; connector: string; name: string; demonstration: boolean; config: Record<string, string>
  created_at: string; certificates: Certificate[]; last_check: CheckRun | null
}
export type Scan = {
  id: string; status: 'queued' | 'running' | 'completed' | 'partial' | 'failed'
  requested_at: string; started_at: string | null; finished_at: string | null
  problem: string | null; gaps: { call: string; reason: string }[]
  counts: Record<'applications' | 'credentials' | 'new' | 'changed' | 'returned' | 'missing' | 'gaps', number>
}

export type Alert = {
  id: string; kind: 'credential_expiry' | 'certificate_expiry' | 'scan_problem' | 'delivery_problem'
  subject: string | null; connection_id: string | null; connection_name: string | null; demonstration: boolean
  credential_id: string | null; credential_kind: 'client_secret' | 'certificate' | 'saml_signing_certificate' | null; credential_name: string | null
  expires_at: string | null; detail: string; critical: boolean; escalations: number; newer_exists: boolean
  opened_at: string; acknowledged_at: string | null; acknowledged_by: string | null; resolved_at: string | null
  resolution: 'credential_removed' | 'connection_removed' | 'expiry_changed' | 'not_signing' | 'out_of_range' | 'over' | null
}
export type AlertSettings = { thresholds: number[]; critical_days: number; escalate_hours: number; scan_hours: number }
export type AlertOverview = AlertSettings & { checked_at: string | null; mail_ready: boolean; channels: number }
export type Channel = { id: string; kind: 'email' | 'webhook'; name: string; receives: 'all' | 'escalations'; enabled: boolean; label: string; created_at: string }
export type AlertMessage = {
  id: string; channel_id: string | null; channel_name: string; channel_kind: Channel['kind']; kind: 'alerts' | 'test'
  status: 'waiting' | 'sending' | 'sent' | 'failed'; created_at: string; finished_at: string | null; next_attempt_at: string | null
  failures: number; problem: string | null; alerts: number; escalated: number
}

export class ApiError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message)
  }
}

/** Called when the server says that nobody is signed in any more. */
let onSignedOut = () => {}
export const whenSignedOut = (fn: () => void) => { onSignedOut = fn }

export async function api<T = void>(method: string, path: string, body?: unknown): Promise<T> {
  let resp: Response
  try {
    resp = await fetch('/api/v1' + path, {
      method,
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new ApiError(0, 'offline', 'The server cannot be reached. Check your connection and try again.')
  }
  if (resp.status === 204) return undefined as T
  const data = await resp.json().catch(() => null)
  if (!resp.ok) {
    const error = data?.error ?? { code: 'unknown', message: `The server answered with an error (${resp.status}).` }
    if (error.code === 'sign_in_required') onSignedOut()
    throw new ApiError(resp.status, error.code, error.message)
  }
  return data as T
}
