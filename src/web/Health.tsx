import { useEffect, useState } from 'react';
import type { Health as State, HealthRow } from '../core/api.ts';
import { ago, call } from './data.ts';
import { Failed, Icon, plural } from './ui.tsx';

const LOOK: Record<State, [string, string]> = {
  Working: ['ok', 'M3 8.5l3.5 3.5L13 4.5'], Trouble: ['bad', 'M8 2l6.5 12h-13zM8 6.5v3.5M8 11.8v.4'], 'Key refused': ['bad', 'M4 4l8 8M12 4l-8 8'],
  'Limit reached': ['warn', 'M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM8 4.5V8l2.5 1.5'], 'Not used yet': ['none', 'M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13z'], Off: ['none', 'M3 8h10'],
};
const time = (ms: number) => (ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
const num = (n: number) => n.toLocaleString('en-US');

/** How each source did in the last week. */
export function Health() {
  const [rows, setRows] = useState<HealthRow[] | null>(null);
  const [error, setError] = useState('');
  const load = () => { call<HealthRow[]>('GET', 'health').then((r) => { setRows(r); setError(''); }, (e) => setError(e.message)); };
  useEffect(load, []);
  const on = rows?.filter((r) => r.state !== 'Off') ?? [];
  const off = rows?.filter((r) => r.state === 'Off') ?? [];
  const bad = on.filter((r) => r.state === 'Trouble' || r.state === 'Key refused' || r.state === 'Limit reached');
  const asked = on.reduce((n, r) => n + r.ok + r.failed, 0);
  const reused = on.reduce((n, r) => n + r.reused, 0);
  const now = Date.now();
  return (
    <>
      <div className="head"><div><a className="small" href="#/keys">Back to API keys</a><h1>Source health</h1><p className="lead">The last 7 days. Gnosis counts only how each question went, not what was asked or by whom.</p></div>
        <button type="button" className="btn" onClick={load}>Refresh</button></div>
      {error && <Failed text={error} />}
      <p role="status" className="soft">{!rows ? 'Loading' : `${bad.length ? `${plural(bad.length, 'source needs', 'sources need')} attention: ${bad.map((r) => r.name).join(', ')}.` : 'No source needs attention.'} ${plural(asked, 'question')} asked${asked + reused ? `, and ${Math.round(100 * reused / (asked + reused))}% of answers reused` : ''}.`}</p>
      {on.length > 0 && <div className="panel tpanel">
        <table role="table">
          <thead role="rowgroup"><tr role="row">{[['Source', 21], ['State', 21], ['Answered', 13], ['Speed', 14], ['Reused', 9], ['Used today', 13], ['Old', 9]].map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
          <tbody role="rowgroup">{on.map((r) => (
            <tr role="row" key={r.id}>
              <th role="rowheader" scope="row" style={{ fontWeight: 600 }}>{r.name}</th>
              <td role="cell" data-label="State"><span className={'state s-' + LOOK[r.state][0]}><Icon d={LOOK[r.state][1]} size={14} />{r.state}</span>{r.why && <span className="tiny mute" style={{ display: 'block' }}>{r.why}</span>}{r.lastOk && r.state !== 'Working' && <span className="tiny mute" style={{ display: 'block' }}>Last answer {ago(r.lastOk, now)}</span>}</td>
              <td role="cell" data-label="Answered">{r.ok + r.failed ? <>{num(r.ok)} of {num(r.ok + r.failed)}</> : <span className="mute">None</span>}{r.limit > 0 && <span className="tiny mute" style={{ display: 'block' }}>{num(r.limit)} over the limit</span>}{r.refused > 0 && <span className="tiny mute" style={{ display: 'block' }}>{num(r.refused)} with a refused key</span>}</td>
              <td role="cell" data-label="Speed">{r.ok + r.failed ? time(r.average) : <span className="mute">None</span>}{r.slowest > 0 && <span className="tiny mute" style={{ display: 'block' }}>Slowest {time(r.slowest)}</span>}</td>
              <td role="cell" data-label="Reused">{num(r.reused)}</td>
              <td role="cell" data-label="Used today">{r.perDay ? <><span>{num(r.used!)} of {num(r.perDay)}</span><span className="use" aria-hidden="true"><i style={{ width: Math.min(100, 100 * r.used! / r.perDay) + '%' }} /></span></> : <span className="mute">No limit</span>}</td>
              <td role="cell" data-label="Old">{r.old ? num(r.old) : <span className="mute">None</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>}
      {rows && <div className="stack small soft" style={{ gap: 4 }}><p>Reused answers came from an earlier lookup and saved your limit. Old ones are in your saved collections and more than 30 days old, so check those again.</p>{off.length > 0 && <p>Off, because they have no key: {off.map((r) => r.name).join(', ')}.</p>}</div>}
    </>
  );
}
