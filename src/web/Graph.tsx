import { useEffect, useMemo, useRef, useState } from 'react';
import type { GraphView, Node } from '../core/api.ts';
import { layout } from '../core/layout.ts';
import { call } from './data.ts';
import { useMe } from './me.ts';
import { typed } from './Related.tsx';
import { Failed, Pill, plural, Tag, tone, VerdictIcon } from './ui.tsx';

const W = 1000, H = 640, DRAWN = 80, LISTED = 25;
const short = (v: string) => (v.length > 26 ? v.slice(0, 14) + '\u2026' + v.slice(-9) : v);
const R = { saved: 13, found: 7, malware: 10 };

/** A drawing for the eye. The table below it says the same in words. */
export function Graph({ id }: { id: string }) {
  const [data, setData] = useState<GraphView | null>(null);
  const [error, setError] = useState('');
  const [show, setShow] = useState<'shared' | 'all' | null>(null);
  const [at, setAt] = useState('');
  const [picked, setPicked] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [more, setMore] = useState(false);
  const panel = useRef<HTMLElement>(null);
  const { canWrite } = useMe();
  useEffect(() => { call<GraphView>('GET', `collections/${id}/graph`).then(setData, (e) => setError(e.message)); }, [id]);

  const view = useMemo(() => {
    if (!data) return null;
    const near = new Map<string, { node: string; how: string; by: string[] }[]>(data.nodes.map((n) => [n.key, []]));
    for (const e of data.edges) { near.get(e.from)!.push({ node: e.to, how: e.how, by: e.by }); near.get(e.to)!.push({ node: e.from, how: e.how, by: e.by }); }
    const node = new Map(data.nodes.map((n) => [n.key, n]));
    // what ties two saved indicators together, directly or through something else
    const ties = data.nodes.filter((n) => n.kind === 'saved' ? near.get(n.key)!.some((x) => node.get(x.node)!.kind === 'saved' || near.get(x.node)!.length > 1) : near.get(n.key)!.length > 1);
    const mode = show ?? (ties.length ? 'shared' : 'all');
    const nodes = mode === 'shared' ? ties : data.nodes;
    const drawn = nodes.slice(0, DRAWN);
    const has = new Set(drawn.map((n) => n.key));
    const edges = data.edges.filter((e) => has.has(e.from) && has.has(e.to));
    const spot = layout(drawn.map((n) => n.key), edges, W, H);
    // a label that would cover another one is left out, the most connected first
    const boxes: number[][] = drawn.map((n) => { const p = spot.get(n.key)!; const r = R[n.kind]; return [p.x - r, p.y - r, p.x + r, p.y + r]; });
    const label = new Map<string, { x: number; y: number; end: 'start' | 'middle' | 'end' }>();
    for (const n of [...drawn].sort((a, b) => +(a.kind === 'found') - +(b.kind === 'found'))) {
      const p = spot.get(n.key)!;
      const wide = short(n.value).length * 7.9 + 4;
      const r = R[n.kind] + 4;
      for (const [x, y, end] of [[0, r + 13, 'middle'], [0, -r - 4, 'middle'], [r, 4, 'start'], [-r, 4, 'end']] as const) {
        const left = p.x + x - (end === 'middle' ? wide / 2 : end === 'end' ? wide : 0);
        const b = [left, p.y + y - 13, left + wide, p.y + y + 4];
        if (b[0] < 0 || b[2] > W || b[1] < 0 || b[3] > H || boxes.some((o) => b[0] < o[2] && b[2] > o[0] && b[1] < o[3] && b[3] > o[1])) continue;
        boxes.push(b); label.set(n.key, { x, y, end });
        break;
      }
    }
    return { near, node, ties, mode, nodes, drawn, edges, spot, label };
  }, [data, show]);

  if (!data || !view) return <><h1>Connections</h1>{error ? <Failed text={error} /> : <p role="status">Loading</p>}</>;
  const { near, node, ties, mode, nodes, drawn, edges, spot, label } = view;
  const sel = node.get(at);
  const beside = new Set(sel ? near.get(sel.key)!.map((x) => x.node) : []);
  const can = (n: Node) => canWrite && n.kind === 'found' && !n.held;
  const flip = (n: Node) => setPicked(picked.includes(n.key) ? picked.filter((k) => k !== n.key) : [...picked, n.key]);
  const pick = (k: string, go = false) => { setAt(k); if (go) requestAnimationFrame(() => { panel.current?.focus(); panel.current?.scrollIntoView({ block: 'nearest' }); }); };
  async function lookUp() {
    setBusy(true);
    try { location.hash = '#/lookup/' + (await call<{ id: string }>('POST', 'lookups', { text: picked.map((k) => typed(node.get(k)!)).join('\n'), tlp: data!.tlp })).id; } catch (e) { setError((e as Error).message); setBusy(false); }
  }
  return (
    <>
      <div className="head"><div><a className="small" href={'#/collection/' + id}>Back to {data.name}</a><h1>Connections</h1><Tag tlp={data.tlp} />
        <p className="lead">What the saved answers say about how these indicators hang together. A connection is a lead, not a verdict.</p></div>
        {canWrite && data.nodes.some(can) && <button type="button" className="btn cta" disabled={busy || !picked.length} onClick={lookUp}>{picked.length ? `Look up ${picked.length}` : 'Look up'}</button>}</div>
      {error && <Failed text={error} />}
      {!data.nodes.length ? <p className="soft">The saved answers connect nothing yet. Sources that describe an indicator, such as urlscan.io, Censys or AlienVault OTX, find the most.</p> : <>
        <div role="group" aria-label="Filter connections" className="row">
          {([['shared', 'Shared by several', ties.length], ['all', 'Everything', data.nodes.length]] as const).map(([m, name, k]) => <button type="button" key={m} className="chip" aria-pressed={mode === m} onClick={() => { setShow(m); setAt(''); setMore(false); }}>{name}<b>{k}</b></button>)}
        </div>
        {!nodes.length ? <p className="soft">Nothing connects two of the saved indicators.</p> : <>
          <div className="cols">
            <div className="panel list" style={{ padding: 0, overflow: 'hidden' }}>
              <ul className="keyrow small soft" aria-label="What the shapes mean">
                <li><i className="dot saved" />Saved, with its verdict</li><li><i className="dot found" />Mentioned by a source</li><li><i className="dot mal" />Malware name</li>
              </ul>
              <div className="canvas" role="region" aria-label="Drawing of the connections" tabIndex={0}>
                <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`${plural(drawn.length, 'point')} and ${plural(edges.length, 'connection')}. The table below lists them all.`} className={sel ? 'chosen' : ''}>
                  {edges.map((e) => { const a = spot.get(e.from)!, b = spot.get(e.to)!; return <line key={e.from + e.to} x1={a.x} y1={a.y} x2={b.x} y2={b.y} className={at && (e.from === at || e.to === at) ? 'near' : ''} />; })}
                  {drawn.map((n) => { const p = spot.get(n.key)!; const r = R[n.kind]; const l = label.get(n.key); return (
                    <g key={n.key} transform={`translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})`} className={`node ${n.kind} ${n.verdict ? tone(n.verdict) : ''} ${n.key === at ? 'at' : beside.has(n.key) ? 'near' : ''}`} onClick={() => pick(n.key)}>
                      <title>{`${n.value}, ${n.type}${n.verdict ? ', ' + n.verdict : ''}`}</title>
                      <circle r={Math.max(r + 6, 16)} className="hit-area" />
                      {n.kind === 'malware' ? <rect x={-r + 1} y={-r + 1} width={2 * r - 2} height={2 * r - 2} transform="rotate(45)" /> : <circle r={r} />}
                      {n.kind === 'saved' && n.verdict && <g transform="translate(-8 -8)"><VerdictIcon v={n.verdict} /></g>}
                      {l && <text x={l.x} y={l.y} textAnchor={l.end}>{short(n.value)}</text>}
                    </g>); })}
                </svg>
              </div>
            </div>
            <aside ref={panel} tabIndex={-1} className="target detail" aria-label="Selected point">
              {!sel ? <p className="soft">Choose a point in the drawing, or a name in the table, to see what it is connected to.</p> : <>
                <div className="stack" style={{ gap: 12, alignItems: 'flex-start' }}><span className="small mute">{sel.type}</span><h2>{sel.value}</h2>{sel.verdict && <Pill v={sel.verdict} />}</div>
                <ul className="found">{near.get(sel.key)!.map((x) => <li key={x.node}><span className="what"><button type="button" className="link mono" style={{ textAlign: 'left' }} onClick={() => pick(x.node)}>{node.get(x.node)!.value}</button><span className="small soft">{x.how}, by {x.by.join(', ')}</span></span></li>)}</ul>
              </>}
            </aside>
          </div>
          {(nodes.length > drawn.length || data.left > 0 || data.alone > 0) && <p className="small soft">{[nodes.length > drawn.length && `The drawing shows the ${DRAWN} most connected of ${nodes.length}.`, data.left > 0 && `${plural(data.left, 'less connected one')} left out.`, data.alone > 0 && `${plural(data.alone, 'saved indicator')} ${data.alone === 1 ? 'has' : 'have'} no connections.`].filter(Boolean).join(' ')}</p>}
          <section className="panel tpanel" aria-label="All connections">
            <table role="table">
              <thead role="rowgroup"><tr role="row">{[['Name', 40], ['Type', 13], ['Connected to', 31], ['Verdict', 16]].map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
              <tbody role="rowgroup">{(more ? nodes : nodes.slice(0, LISTED)).map((n) => { const all = near.get(n.key)!; return (
                <tr role="row" key={n.key} className={n.key === at ? 'on' : ''}>
                  <th role="rowheader" scope="row"><span className="named">{canWrite && (can(n) ? <input type="checkbox" className="check" aria-label={'Look up ' + n.value} checked={picked.includes(n.key)} onChange={() => flip(n)} /> : <span className="check" />)}<button type="button" className="pick" aria-pressed={n.key === at} onClick={() => pick(n.key, true)}>{n.value}</button></span></th>
                  <td role="cell" data-label="Type">{n.type}</td>
                  <td role="cell" data-label="Connected to">{all.slice(0, 2).map((x) => <span key={x.node} className="mono" style={{ display: 'block' }}>{short(node.get(x.node)!.value)}</span>)}{all.length > 2 && <span className="small mute">and {all.length - 2} more</span>}</td>
                  <td role="cell" data-label="Verdict">{n.verdict ? <Pill v={n.verdict} /> : <span className="mute">{n.kind === 'malware' ? 'A name only' : n.held ? 'Never looked up' : 'Not looked up'}</span>}</td>
                </tr>); })}</tbody>
            </table>
          </section>
          {nodes.length > LISTED && <button type="button" className="btn" style={{ alignSelf: 'flex-start' }} onClick={() => setMore(!more)}>{more ? 'Show fewer' : `Show all ${nodes.length}`}</button>}
        </>}
      </>}
    </>
  );
}
