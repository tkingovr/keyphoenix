export type Role = 'viewer' | 'operator' | 'approver' | 'admin'
export type User = { id: string; username: string; display_name: string; role: Role; disabled: boolean; created_at: string }
export type Session = { user: User; permissions: string[] }
export type Token = { id: string; name: string; permissions: string[]; created_at: string; expires_at: string; last_used_at: string | null }
export type Field = { key: string; label: string; help: string; format: 'guid' | 'boolean' | 'host' | 'text'; example?: string; required: boolean; fixed: boolean }
export type Capability = { kind: string; capability: string; level: 'supported' | 'partial' | 'guided' | 'unavailable'; reason?: string }
export type Connector = { id: string; name: string; description: string; demonstration: boolean; uses_certificate: boolean; public_key_only: boolean; fields: Field[]; capabilities: Capability[] }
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
