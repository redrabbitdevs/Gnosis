import { useEffect, useState, type FormEvent } from 'react';
import type { SafetyView } from '../core/api.ts';
import { call, date, PAGES } from './data.ts';
import { useMe } from './me.ts';
import { Failed } from './ui.tsx';

/** Known-safe warnings, and where alerts are sent. */
export function Safety() {
  const { admin } = useMe();
  const [data, setData] = useState<SafetyView | null>(null);
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  useEffect(() => { call<SafetyView>('GET', 'safety').then(setData, (e) => setError(e.message)); }, []);
  if (!data) return error ? <Failed text={error} /> : null;
  const act = (method: string, path: string, body: unknown, done: string) => call<SafetyView>(method, 'safety/' + path, body).then((d) => { setData(d); setSaid(done); setError(''); }, (e) => { setError(e.message); setSaid(''); });
  const { host, quiet } = data.alerts;
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    const hook = String(f.get('hook')).trim();
    act('PUT', 'messages', { quiet: f.has('quiet'), ...(hook ? { hook } : {}) }, 'Saved.').then(() => form.reset());
  }
  const oldest = Math.min(...data.lists.filter((l) => l.at).map((l) => l.at!));
  return (
    <>
      <section className="panel stack">
        <div><h2>Known-safe warnings</h2><p className="soft">A match adds a caution next to the verdict. It never changes the verdict, because attackers use shared services too.</p></div>
        <ul>{data.lists.map((l) => <li key={l.id}><label className="tick"><input type="checkbox" checked={l.on} disabled={!admin} onChange={() => act('PUT', 'list', { id: l.id, on: !l.on }, `${l.name} turned ${l.on ? 'off' : 'on'}.`)} /><span>{l.name}<small>{l.means}{l.at === null && '. Not copied yet'}</small></span></label></li>)}</ul>
        <p className="small mute">From the open <a href="https://github.com/MISP/misp-warninglists" target="_blank" rel="noopener noreferrer" aria-label="MISP warning lists, new tab">MISP warning lists</a>. Copied here once a week, so checking against them sends nothing out.{Number.isFinite(oldest) && ` Last copied ${date(oldest)}.`}</p>
      </section>
      {admin && !PAGES && <form className="panel stack" onSubmit={save} key={host + quiet}>
        <div><h2>Recheck alerts</h2><p className="soft">Changes always appear at the top of Saved. You can also have a message sent.</p></div>
        <label className="field" style={{ maxWidth: 640 }}>{host ? `New webhook address (empty keeps the one at ${host})` : 'Slack or Teams webhook address'}<input name="hook" type="url" className="input" placeholder="https://" autoComplete="off" /></label>
        <label className="tick"><input type="checkbox" name="quiet" defaultChecked={quiet} /><span>Leave indicators out of messages<small>Always on for TLP:RED</small></span></label>
        <div className="row"><button className="btn cta">Save alerts</button>
          {host && <><button type="button" className="btn" onClick={() => act('POST', 'test', {}, 'Test sent.')}>Send a test</button><button type="button" className="btn" onClick={() => act('PUT', 'messages', { hook: '', quiet }, 'Messages turned off.')}>Stop messages</button></>}</div>
      </form>}
      {error && <Failed text={error} />}
      <p role="status">{said}</p>
    </>
  );
}
