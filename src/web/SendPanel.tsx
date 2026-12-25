import { useEffect, useState } from 'react';
import type { CollectionView, Outlet } from '../core/api.ts';
import { ago, call } from './data.ts';
import { KIND } from './Integrations.tsx';
import { Failed, plural } from './ui.tsx';

/** Sends a collection to the tools an admin connected. */
export function SendPanel({ data, admin, onClose }: { data: CollectionView; admin: boolean; onClose: () => void }) {
  const [list, setList] = useState<Outlet[] | null>(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const path = `collections/${data.id}/send`;
  useEffect(() => { call<Outlet[]>('GET', path).then(setList, (e) => setError(e.message)); }, []);
  const run = (method: string, body: { to: string; auto?: boolean }) => { setBusy(body.to); setError(''); call<Outlet[]>(method, path, body).then(setList, (e) => setError(e.message)).finally(() => setBusy('')); };
  const now = Date.now();
  return (
    <section className="target stack" aria-label="Send">
      <div className="between"><h2>Send</h2><button type="button" className="btn" onClick={onClose}>Done</button></div>
      <p className="small soft">Only malicious, exploited, suspicious and team-confirmed indicators go. If one is cleared or removed later, the next send takes it back. Notes and tags stay here.</p>
      {error && <Failed text={error} />}
      {list && !list.length && <p className="soft">No tools are connected. {admin ? <>Add one under <a href="#/integrations">Integrations</a>.</> : 'An admin can add one under Settings.'}</p>}
      {!!list?.length && <ul className="found">{list.map((o) => (
        <li key={o.id}><span className="what"><b>{o.name}</b><span className="small soft">{KIND[o.kind]}, up to {o.tlp}</span>
          <span role="status" className={o.failed ? 'small care' : 'small mute'}>{busy === o.id ? 'Sending' : o.failed ? 'Failed. ' + o.note : o.at ? `${o.note} ${plural(o.there, 'indicator')} there, ${ago(o.at, now)}.` : o.allowed ? 'Nothing sent yet.' : ''}{!o.allowed && ` ${data.tlp ?? 'A collection without a label'} may not go there.`}</span></span>
          <span className="row" style={{ gap: 16, padding: '8px 0' }}>
            <label className="tick"><input type="checkbox" checked={o.auto} disabled={!!busy || (!o.allowed && !o.auto)} onChange={() => run('PUT', { to: o.id, auto: !o.auto })} /><span>Keep in step<span className="sr"> with {o.name}</span></span></label>
            <button type="button" className="btn" disabled={!!busy || (!o.allowed && !o.there)} aria-label={(o.allowed ? 'Send now: ' : 'Take back: ') + o.name} onClick={() => run('POST', { to: o.id })}>{o.allowed ? 'Send now' : 'Take back'}</button>
          </span></li>
      ))}</ul>}
    </section>
  );
}
