import { useState, type FormEvent } from 'react';
import type { SessionView } from '../core/api.ts';
import { call } from './data.ts';
import { useMe } from './me.ts';
import { HINT, Password } from './SignIn.tsx';
import { Failed } from './ui.tsx';

export function Account({ session, reload }: { session: SessionView; reload: () => void }) {
  const me = useMe().me!;
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  const send = (path: string, done: string) => (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    call('PUT', 'account/' + path, Object.fromEntries(new FormData(form))).then(() => { setSaid(done); setError(''); if (path === 'password') form.reset(); reload(); }, (x) => { setError(x.message); setSaid(''); });
  };
  return (
    <>
      <div className="head"><div><h1>Your account</h1><p className="soft">{me.email}, {me.role.toLowerCase()}</p></div>
        <button type="button" className="btn" onClick={() => call('POST', 'session/out', {}).then(reload, (e) => setError(e.message))}>Sign out</button></div>
      {error && <Failed text={error} />}
      <p role="status">{said}</p>
      <div className="cols">
        <form className="panel stack" style={{ flex: '1 1 320px', alignSelf: 'flex-start' }} onSubmit={send('name', 'Name saved.')}>
          <h2>Name</h2>
          <label className="field">Your name<input name="name" required maxLength={100} className="input" defaultValue={me.name} autoComplete="name" /></label>
          <button className="btn" style={{ alignSelf: 'flex-start' }}>Save name</button>
          {session.sso && <><h2>Company sign-in</h2><p className="soft">{me.sso ? 'Connected.' : 'Not connected yet.'}</p><a className="btn" style={{ alignSelf: 'flex-start' }} href="/auth/start?link=1">{me.sso ? 'Connect a different account' : 'Connect company sign-in'}</a></>}
        </form>
        {(session.passwords || me.password) && <form className="panel stack" style={{ flex: '1 1 320px', alignSelf: 'flex-start' }} onSubmit={send('password', 'Password changed. Other devices were signed out.')}>
          <h2>{me.password ? 'Change password' : 'Set a password'}</h2>
          <input type="hidden" name="username" autoComplete="username" value={me.email} readOnly />
          {me.password && <Password name="old" label="Current password" />}
          <Password name="password" label="New password" fresh hint={HINT} />
          <button className="btn" style={{ alignSelf: 'flex-start' }}>Save password</button>
        </form>}
      </div>
    </>
  );
}
