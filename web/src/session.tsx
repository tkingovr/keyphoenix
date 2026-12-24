import { createContext, useContext } from 'react'
import type { Session } from './api'

export const SessionContext = createContext<Session | null>(null)

/** Whether the person may do something. The server decides; this only hides buttons. */
export const useCan = (permission: string) => useContext(SessionContext)?.permissions.includes(permission) ?? false
