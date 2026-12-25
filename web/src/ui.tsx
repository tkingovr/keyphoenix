import { useCallback, useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { ApiError, api } from './api'

export const date = (iso: string) => new Date(iso).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
export const dateTime = (iso: string) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })

/** Loads from the API and offers a way to load again. */
export function useLoad<T>(path: string) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const latest = useRef(0)
  const reload = useCallback(async () => {
    const mine = ++latest.current // an older, slower answer must not replace a newer one
    setLoading(true)
    try {
      const answer = await api<T>('GET', path)
      if (mine !== latest.current) return
      setData(answer)
      setError('')
    } catch (e) {
      if (mine === latest.current) setError(message(e))
    } finally {
      if (mine === latest.current) setLoading(false)
    }
  }, [path])
  useEffect(() => { void reload() }, [reload])
  return { data, setData, error, loading, reload }
}

export const message = (e: unknown) => (e instanceof ApiError ? e.message : 'Something went wrong in this page. Reload it and try again.')

/** Runs one action at a time and keeps its error. */
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const run = async (fn: () => Promise<void>) => {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      await fn()
    } catch (e) {
      setError(message(e))
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run }
}

export function Problem({ children }: { children?: ReactNode }) {
  return children ? <p className="problem" role="alert">{children}</p> : null
}

export function Input({ label, help, ...props }: { label: string; help?: string } & React.ComponentProps<'input'>) {
  const id = useId()
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <input id={id} aria-describedby={help ? id + 'h' : undefined} {...props} />
      {help && <p id={id + 'h'} className="help">{help}</p>}
    </div>
  )
}

/** A form that hands over its fields as text and shows what went wrong. */
export function Form({ submit, busyLabel, onSubmit, children, secondary }: {
  submit: string; busyLabel: string; secondary?: ReactNode; children: ReactNode
  onSubmit: (values: Record<string, string>, form: HTMLFormElement) => Promise<void>
}) {
  const { busy, error, run } = useAction()
  const send = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const form = e.currentTarget
    const values: Record<string, string> = {}
    new FormData(form).forEach((v, k) => { values[k] = String(v) })
    void run(() => onSubmit(values, form))
  }
  return (
    <form onSubmit={send}>
      {children}
      <Problem>{error}</Problem>
      <div className="actions">
        <button className="primary" disabled={busy}>{busy ? busyLabel : submit}</button>
        {secondary}
      </div>
    </form>
  )
}

/** Asks before something that cannot be undone. */
export function Confirm({ open, title, action, busyLabel, onConfirm, onClose, children }: {
  open: boolean; title: string; action: string; busyLabel: string; children: ReactNode
  onConfirm: () => Promise<void>; onClose: () => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  const { busy, error, run } = useAction()
  useEffect(() => {
    if (open) ref.current?.showModal()
    else ref.current?.close()
  }, [open])
  return (
    <dialog ref={ref} aria-labelledby={titleId} onClose={onClose}>
      <h2 id={titleId}>{title}</h2>
      {children}
      <Problem>{error}</Problem>
      <div className="actions">
        <button className="danger" disabled={busy} onClick={() => void run(onConfirm)}>{busy ? busyLabel : action}</button>
        <button onClick={onClose}>Cancel</button>
      </div>
    </dialog>
  )
}
