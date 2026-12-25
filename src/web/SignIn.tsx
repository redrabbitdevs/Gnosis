import { useEffect, useState, type FormEvent } from 'react';
import type { Role, SessionView } from '../core/api.ts';
import { call } from './data.ts';
import { Failed } from './ui.tsx';

export const HINT = 'At least 15 characters. A few unrelated words work well. Any characters are fine.';
/** Pasting is never blocked, so password managers work. */
export function Password({ name, label, fresh = false, hint }: { name: string; label: string; fresh?: boolean; hint?: string }) {
  const [show, setShow] = useState(false);
  return (
    <div className="stack" style={{ gap: 6 }}>
      <div className="between"><label htmlFor={'p-' + name} style={{ fontWeight: 500 }}>{label}</label><button type="button" className="link small" style={{ marginRight: 0 }} aria-label={(show ? 'Hide ' : 'Show ') + label.toLowerCase()} onClick={() => setShow(!show)}>{show ? 'Hide' : 'Show'}</button></div>
      <input id={'p-' + name} name={name} type={show ? 'text' : 'password'} required className="input" autoComplete={fresh ? 'new-password' : 'current-password'} aria-describedby={hint ? 'h-' + name : undefined} />
      {hint && <p id={'h-' + name} className="small soft">{hint}</p>}
    </div>
  );
}

/** Signing in, using an invite link and creating the first account, all on one screen. */
export function SignIn({ session, token, first, problem, onDone, onCancel }: { session: SessionView; token?: string; first?: boolean; problem?: string; onDone: () => void; onCancel?: () => void }) {
  const [invite, setInvite] = useState<{ email: string; role: Role; again: boolean } | null>(null);
  const [error, setError] = useState(problem ?? '');
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (token) call<NonNullable<typeof invite>>('POST', 'session/invite', { token }).then(setInvite, (e) => setError(e.message)); }, [token]);
  const fresh = !!token || !!first;
  const title = first ? 'Create the first account' : invite?.again ? 'Set up your sign-in again' : token ? 'Join Gnosis' : 'Sign in';
  useEffect(() => { document.title = title + ' | Gnosis'; }, [title]);
  async function go(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.currentTarget));
    setBusy(true); setError('');
    try { await call('POST', 'session/' + (first ? 'first' : token ? 'join' : 'in'), { ...f, ...(token ? { token } : {}) }); onDone(); } catch (x) { setError((x as Error).message); setBusy(false); }
  }
  const useSso = session.sso && !first && (!token || invite);
  // with passwords off, the emergency admin can still open this
  const [emergency, setEmergency] = useState(false);
  const form = first || (token ? !!invite && session.passwords : session.passwords || emergency);
  return (
    <section className="target stack gate" aria-labelledby="gate">
      <div><h1 id="gate">{title}</h1>
        {first && <p className="soft">You will be the admin. Everything saved so far becomes yours, and from then on everyone has to sign in.</p>}
        {invite && <p className="soft">{invite.email}, {invite.role === 'Admin' ? 'admin' : invite.role.toLowerCase()}.</p>}
      </div>
      {error && <Failed text={error} />}
      {useSso && <a className="btn cta big" href={'/auth/start' + (token ? '?join=' + encodeURIComponent(token) : '')}>Continue with company sign-in</a>}
      {useSso && form && <p className="small mute" style={{ textAlign: 'center' }}>or use a password</p>}
      {form && <form className="stack" onSubmit={go}>
        {fresh && !invite?.again && <label className="field">Your name<input name="name" required maxLength={100} className="input" autoComplete="name" /></label>}
        {!token && <label className="field">Email<input name="email" type="email" required className="input" autoComplete="username" /></label>}
        <Password name="password" label="Password" fresh={fresh} hint={fresh ? HINT : undefined} />
        <div className="row"><button className={'btn big' + (useSso ? '' : ' cta')} style={{ flex: '1 1 auto' }} disabled={busy}>{busy ? 'One moment' : first ? 'Create admin account' : token ? (invite?.again ? 'Save and sign in' : 'Join') : 'Sign in'}</button>{onCancel && <button type="button" className="btn big" onClick={onCancel}>Cancel</button>}</div>
      </form>}
      {!fresh && !form && <button type="button" className="link quiet" style={{ alignSelf: 'flex-start' }} onClick={() => setEmergency(true)}>Emergency admin sign-in</button>}
      {!fresh && <p className="small soft">No account, or forgot your password? Ask an admin for a new link.</p>}
      {token && <p className="small"><a href="#/">Go to sign-in</a></p>}
    </section>
  );
}
