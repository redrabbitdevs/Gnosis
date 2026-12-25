import { useEffect, useState } from 'react';
import type { HistoryRow } from '../core/api.ts';
import { call, dateTime } from './data.ts';
import { Failed, Pill, plural, VERDICTS } from './ui.tsx';

export function History() {
  const [q, setQ] = useState('');
  const [rows, setRows] = useState<HistoryRow[] | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    let live = true;
    const t = setTimeout(() => call<HistoryRow[]>('GET', 'history?q=' + encodeURIComponent(q)).then((r) => { if (live) { setRows(r); setError(''); } }, (e) => { if (live) setError(e.message); }), q ? 250 : 0);
    return () => { live = false; clearTimeout(t); };
  }, [q]);
  const say = (r: HistoryRow) => VERDICTS.filter((v) => r.tally[v]).map((v) => `${r.tally[v]} ${v.toLowerCase()}`).join(', ');
  return (
    <>
      <div className="head"><div><h1>History</h1><p className="lead">Opening a lookup shows the answers as they were and asks nothing new. Lookups are deleted after 90 days. What you save to a collection stays.</p></div></div>
      <label className="field" style={{ maxWidth: 520 }}>Find an indicator<input type="search" className="input" spellCheck={false} value={q} onChange={(e) => setQ(e.target.value)} /></label>
      {error && <Failed text={error} />}
      <p role="status" className="soft">{!rows ? 'Loading' : q.trim() ? (rows.length ? `Found in ${plural(rows.length, 'lookup')}, newest first.` : 'Nobody has looked that up in the last 90 days.') : rows.length ? plural(rows.length, 'lookup') + ', newest first.' : 'No lookups yet.'}</p>
      {!!rows?.length && <div className="panel tpanel">
        <table role="table">
          <thead role="rowgroup"><tr role="row">{[['When', 18], ['Looked up', 34], ['Verdict then', 30], ['Results', 18]].map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
          <tbody role="rowgroup">{rows.map((r) => {
            const only = r.hits.length === 1 ? r.hits[0].verdict : r.count === 1 ? VERDICTS.find((v) => r.tally[v]) : undefined;
            return (
              <tr role="row" key={r.id}>
                <th role="rowheader" scope="row">{dateTime(r.at)}</th>
                <td role="cell" data-label="Looked up"><span className="mono">{r.first}</span>{r.count > 1 && <span className="tiny mute" style={{ display: 'block' }}>and {r.count - 1} more</span>}</td>
                <td role="cell" data-label="Verdict then">{only ? <Pill v={only} /> : say(r)}</td>
                <td role="cell" data-label="Results"><a href={'#/lookup/' + r.id} aria-label={`Open results, ${dateTime(r.at)}, ${r.first}`}>Open results</a></td>
              </tr>
            );
          })}</tbody>
        </table>
      </div>}
    </>
  );
}
