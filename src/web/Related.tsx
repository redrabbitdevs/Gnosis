import { useEffect, useState } from 'react';
import type { LinksView } from '../core/api.ts';
import { call } from './data.ts';
import { Failed, Pill, plural } from './ui.tsx';

// an MD5 and an imphash look alike, so the type goes along
const PREFIX: Record<string, string> = { imphash: 'imphash:', Certificate: 'cert:', MD5: 'md5:', 'SHA-256': 'sha256:' };
export const typed = (x: { type: string; value: string }) => (PREFIX[x.type] ?? '') + x.value;

/** What the answers for one indicator mention. Nothing is asked until someone chooses it. */
export function Related({ id, pos }: { id: string; pos: string }) {
  const [data, setData] = useState<LinksView | null>(null);
  const [error, setError] = useState('');
  const [picked, setPicked] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  useEffect(() => { call<LinksView>('GET', `related/${id}/${pos}`).then(setData, (e) => setError(e.message)); }, [id, pos]);
  if (!data) return <><h1>Related indicators</h1>{error ? <Failed text={error} /> : <p role="status">Loading</p>}</>;
  const open = data.links.filter((l) => !l.held);
  const all = picked.length === open.length;
  async function go() {
    setBusy(true);
    try { location.hash = '#/lookup/' + (await call<{ id: string }>('POST', 'lookups', { text: picked.join('\n'), tlp: data!.tlp })).id; } catch (e) { setError((e as Error).message); setBusy(false); }
  }
  return (
    <>
      <div className="head"><div><a className="small" href={'#/lookup/' + id}>Back to results</a><h1>Related indicators</h1><p className="lead">Connected to <span className="mono">{data.value}</span>. These come from answers you already have. A connection is a lead, not a verdict.</p></div>
        <button type="button" className="btn cta" disabled={busy || !picked.length} onClick={go}>{picked.length ? `Look up ${picked.length}` : 'Look up'}</button></div>
      {error && <Failed text={error} />}
      {!data.links.length ? <p className="soft">The answers mention nothing else.</p> : <>
        {open.length > 1 && <div className="row"><button type="button" className="btn" onClick={() => setPicked(all ? [] : open.map(typed))}>{all ? 'Select none' : 'Select all'}</button><span role="status" className="soft">{plural(picked.length, 'indicator')} selected</span></div>}
        <div className="panel tpanel">
          <table role="table">
            <thead role="rowgroup"><tr role="row">{[['Indicator', 44], ['Connection', 22], ['Found by', 18], ['Last verdict', 16]].map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
            <tbody role="rowgroup">{data.links.map((l) => {
              const text = typed(l);
              return (
                <tr role="row" key={l.type + l.value}>
                  <th role="rowheader" scope="row"><label className="tick" style={{ padding: 0 }}><input type="checkbox" disabled={l.held} checked={picked.includes(text)} onChange={() => setPicked(picked.includes(text) ? picked.filter((x) => x !== text) : [...picked, text])} /><span><span className="mono" style={{ overflowWrap: 'anywhere' }}>{l.value}</span><small>{l.held ? 'On your never look up list' : l.type}</small></span></label></th>
                  <td role="cell" data-label="Connection">{l.how}</td>
                  <td role="cell" data-label="Found by">{l.by.join(', ')}</td>
                  <td role="cell" data-label="Last verdict">{l.verdict ? <Pill v={l.verdict} /> : <span className="mute">Not looked up</span>}</td>
                </tr>
              );
            })}</tbody>
          </table>
        </div>
      </>}
    </>
  );
}
