import { createContext, useContext } from 'react';
import type { SessionView } from '../core/api.ts';

/** Who is using Gnosis. Buttons are hidden with this; the server checks every request itself. */
export const Session = createContext<SessionView>({ on: false, me: null, sso: false, passwords: true });
export function useMe() {
  const { on, me } = useContext(Session);
  const role = on ? me?.role ?? 'Viewer' : 'Admin';
  return { on, me, admin: role === 'Admin', canWrite: role !== 'Viewer' };
}
