import { useEffect, useState, type FormEvent } from 'react';
import type { Agreement, Preview, RulesView } from '../core/api.ts';
import { STANDARD, TRUSTS, type Policy, type Trust } from '../core/policy.ts';
import { SOURCES } from '../core/sources/index.ts';
import { call, date, dateTime } from './data.ts';
import { sourceName } from './answers.tsx';
import { useMe } from './me.ts';
import { Drop, Failed, Pill, plural } from './ui.tsx';

const JUDGES = SOURCES.filter((s) => s.judges);
const share = (n: number, of: number) => `${n} of ${of}${of ? ` (${Math.round(100 * n / of)}%)` : ''}`;

export function Rules() {
  const [data, setData] = useState<RulesView | null>(null);
  const [error, setError] = useState('');
  const [part, setPart] = useState<'rules' | 'agree'>('rules');
  useEffect(() => { call<RulesView>('GET', 'rules').then(setData, (e) => setError(e.message)); }, []);
  const last = data?.history[0];
  return (
    <>
      <div className="head"><div><a className="small" href="#/settings">Back to settings</a><h1>Verdict rules</h1>
        <p className="lead">{!data ? '' : last ? `Version ${data.version}, ${last.by ? `by ${last.by}, ` : ''}${dateTime(last.at)}. ${last.why}` : 'The standard rules that come with Gnosis.'}</p></div></div>
      {error && <Failed text={error} />}
      <div role="group" aria-label="Parts of this page" className="row">{([['rules', 'Rules'], ['agree', 'Agreement with your team']] as const).map(([p, name]) => <button type="button" key={p} className="chip" aria-pressed={part === p} onClick={() => setPart(p)}>{name}</button>)}</div>
      {!data ? !error && <p role="status">Loading</p> : part === 'rules' ? <Editor key={data.version} data={data} onSaved={setData} /> : <Agree />}
    </>
  );
}

function Editor({ data, onSaved }: { data: RulesView; onSaved: (d: RulesView) => void }) {
  const { admin } = useMe();
  const [p, setP] = useState<Policy>(data.policy);
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  const [seen, setSeen] = useState<Preview | null>(null);
  const put = (x: Partial<Policy>) => { setP({ ...p, ...x }); setSeen(null); setSaid(''); };
  const same = JSON.stringify(p) === JSON.stringify(data.policy);
  const say = (e: Error) => { setError(e.message); setSaid(''); };
  const num = (label: string, value: number, on: (n: number) => void, hint: string, min = 1, max = 100) => (
    <label className="field" style={{ flex: '1 1 220px' }}><span>{label}</span><input type="number" min={min} max={max} required className="input" value={Number.isNaN(value) ? '' : value} onChange={(e) => on(e.target.valueAsNumber)} /><span className="tiny mute">{hint}</span></label>
  );
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    call<RulesView>('PUT', 'rules', { policy: p, why: new FormData(e.currentTarget).get('why'), from: data.version }).then(onSaved, say);
  }
  function except(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    const until = String(f.get('until'));
    put({ exceptions: [...p.exceptions, { value: String(f.get('value')).trim(), source: String(f.get('source')), why: String(f.get('why')).trim(), until: until ? +new Date(until + 'T23:59:59') : null }] });
    form.reset();
  }
  return (
    <>
      <fieldset disabled={!admin} className="stack" style={{ gap: 28 }}>
        <legend className="sr">Rules</legend>
        <section className="panel stack">
          <div><h2>What makes something malicious</h2><p className="soft">One flag makes it suspicious. These numbers say when it becomes malicious.</p></div>
          <div className="row" style={{ alignItems: 'flex-start', gap: 20 }}>
            {num('Unrelated sources that must agree', p.need, (need) => put({ need }), 'Sources run by the same people count once', 1, 5)}
            {num('VirusTotal scanners that count as a flag', p.scanners, (scanners) => put({ scanners }), 'Of about 90')}
            {num('VirusTotal scanners that are enough alone', p.many, (many) => put({ many }), 'Without any other source')}
            {num('AbuseIPDB confidence that counts as a flag', p.reports, (reports) => put({ reports }), 'In percent')}
          </div>
        </section>
        <section className="panel stack">
          <div><h2>How far each source is trusted</h2><p className="soft">“Supports only” can make something suspicious, but never malicious. “Left out” is still shown, but not counted.</p></div>
          <div className="trust">{JUDGES.map((s) => <label className="field" key={s.id}>{s.name}<select className="input" value={p.trust[s.id] ?? 'normal'} onChange={(e) => { const trust = { ...p.trust }; if (e.target.value === 'normal') delete trust[s.id]; else trust[s.id] = e.target.value as Trust; put({ trust }); }}>{Object.entries(TRUSTS).map(([t, name]) => <option key={t} value={t}>{name}</option>)}</select></label>)}</div>
        </section>
        <section className="panel stack">
          <div><h2>How long a report counts</h2><p className="soft">In days since the source last saw it. Older reports only support others. 0 means they always count, and so does a report without a date.</p></div>
          <div className="row" style={{ alignItems: 'flex-start', gap: 20 }}>
            {([['address', 'Addresses', 'These change hands quickly'], ['name', 'Domains and links', ''], ['file', 'Files', 'A bad file stays bad']] as const).map(([k, name, hint]) => <span key={k} style={{ display: 'contents' }}>{num(name, p.expiry[k], (n) => put({ expiry: { ...p.expiry, [k]: n } }), hint, 0, 3650)}</span>)}
          </div>
        </section>
      </fieldset>
      <section className="panel stack">
        <div><h2>Exceptions</h2><p className="soft">Flags on these are shown but not counted. A domain covers its subdomains, and a range its addresses. A link needs its own entry, because safe sites host bad links too.</p></div>
        {p.exceptions.length > 0 && <ul className="found">{p.exceptions.map((x, i) => <li key={i}><span className="what"><span className="mono">{x.value}</span><span className="small soft">{x.why}</span><span className="small mute">{x.source ? sourceName(x.source) : 'Every source'}{x.until && `, until ${date(x.until)}`}</span></span>{admin && <button type="button" className="link quiet" style={{ marginRight: 0 }} aria-label={'Remove exception: ' + x.value} onClick={() => put({ exceptions: p.exceptions.filter((_, j) => j !== i) })}>Remove</button>}</li>)}</ul>}
        {!p.exceptions.length && !admin && <p className="soft">None.</p>}
        {admin && <form className="row" style={{ alignItems: 'flex-end', gap: 16 }} onSubmit={except}>
          <label className="field" style={{ flex: '2 1 220px' }}>Domain, address, range or exact value<input name="value" required className="input" spellCheck={false} autoComplete="off" /></label>
          <label className="field" style={{ flex: '2 1 200px' }}>Why<input name="why" required maxLength={200} className="input" autoComplete="off" /></label>
          <label className="field" style={{ flex: '1 1 150px' }}>Source<select name="source" className="input"><option value="">Every source</option>{JUDGES.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
          <label className="field" style={{ flex: '1 1 150px' }}>Until (optional)<input name="until" type="date" className="input" /></label>
          <button className="btn">Add exception</button>
        </form>}
      </section>
      {admin && <form className="target stack" aria-label="Save the rules" onSubmit={save}>
        <div className="between"><h2>{same ? 'Nothing changed yet' : 'Save as version ' + (data.version + 1)}</h2><button type="button" className="link" onClick={() => { put(STANDARD); setSaid('The standard rules are filled in. Save to use them.'); }}>Fill in the standard rules</button></div>
        {seen && <div role="status" className="stack" style={{ gap: 8 }}>
          <p>{seen.changed ? `${plural(seen.changed, 'verdict')} of ${plural(seen.looked, 'saved indicator')} would change.` : `No verdict would change among ${plural(seen.looked, 'saved indicator')}.`}{seen.decided > 0 && ` Agreement with your team would go from ${share(seen.before, seen.decided)} to ${share(seen.after, seen.decided)}.`}</p>
          {seen.examples.length > 0 && <ul className="found">{seen.examples.map((x) => <li key={x.value}><span className="what mono">{x.value}</span><span className="row" style={{ gap: 8, padding: '8px 0' }}><Pill v={x.was} /><span className="small">to</span><Pill v={x.now} /></span></li>)}</ul>}
        </div>}
        <label className="field" style={{ maxWidth: 640 }}>Why are you changing them?<input name="why" required maxLength={300} className="input" autoComplete="off" /></label>
        {error && <Failed text={error} />}
        <p role="status" className="small soft">{said || 'Lookups use the new rules right away. Saved verdicts stay as they were, with the version that made them.'}</p>
        <div className="row"><button className="btn cta" disabled={same}>Save rules</button><button type="button" className="btn" disabled={same} onClick={() => { call<Preview>('POST', 'rules/preview', { policy: p }).then((r) => { setSeen(r); setError(''); }, say); }}>Try them on saved indicators</button></div>
      </form>}
      {data.history.length > 0 && <div className="drops"><Drop title="Earlier versions" n={plural(data.history.length, 'version')}>
        <ul className="found">{data.history.map((h) => <li key={h.version}><span className="what"><span>Version {h.version}{h.version === data.version && ', in use'}</span><span className="small soft">{h.why}</span><span className="small mute">{h.by && h.by + ', '}{dateTime(h.at)}</span></span>
          {admin && h.version !== data.version && <button type="button" className="link" style={{ marginRight: 0 }} aria-label={`Fill in version ${h.version}`} onClick={() => { call<Policy>('GET', 'rules/' + h.version).then((x) => { put(x); setSaid(`Version ${h.version} is filled in. Save to use it again.`); }, say); }}>Fill in</button>}</li>)}</ul>
      </Drop></div>}
    </>
  );
}

function Agree() {
  const [a, setA] = useState<Agreement | null>(null);
  const [error, setError] = useState('');
  useEffect(() => { call<Agreement>('GET', 'agreement').then(setA, (e) => setError(e.message)); }, []);
  if (!a) return error ? <Failed text={error} /> : <p role="status">Loading</p>;
  const known = a.decided - a.unknown;
  if (!known) return <p className="soft">{a.decided ? 'The answers behind your team’s verdicts are no longer kept.' : 'Nobody has set a team verdict yet. Set one on any result, and it is compared with the rules here.'}</p>;
  return (
    <>
      <section className="panel stack">
        <div><h2>The rules agree with your team on {share(a.right, known)}</h2><p className="soft">Suspicious, malicious and exploited all count as bad. Each verdict is judged by today’s rules, on the answers there were when your team decided.{known < 20 && ' That is too few to rely on yet.'}</p></div>
        <dl className="big-dl"><dt>False alarms</dt><dd>{a.alarms}. The rules called it bad, and your team said false positive.</dd><dt>Missed</dt><dd>{a.missed}. Your team confirmed it, and the rules did not call it bad.</dd>{a.unknown > 0 && <><dt>Not compared</dt><dd>{a.unknown}. The answers are no longer kept.</dd></>}</dl>
      </section>
      {a.sources.length > 0 && <section className="panel tpanel" aria-label="Agreement of each source">
        <table role="table">
          <thead role="rowgroup"><tr role="row">{[['Source', 28], ['Agreed', 18], ['False alarms', 14], ['Missed', 12], ['What you could do', 28]].map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
          <tbody role="rowgroup">{a.sources.map((s) => (
            <tr role="row" key={s.id}>
              <th role="rowheader" scope="row" style={{ fontWeight: 600 }}>{sourceName(s.id)}</th>
              <td role="cell" data-label="Agreed">{share(s.right, s.right + s.missed + s.alarms)}</td><td role="cell" data-label="False alarms">{s.alarms}</td><td role="cell" data-label="Missed">{s.missed}</td>
              <td role="cell" data-label="What you could do">{s.alarms >= 3 && s.alarms > s.right ? 'Often wrong here. Consider “Supports only”.' : <span className="mute">Nothing</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      </section>}
      {a.differ.length > 0 && <section className="stack" aria-label="Where they differ">
        <h2>Where they differ</h2>
        <ul className="found">{a.differ.map((d) => <li key={d.type + d.value}><span className="what"><span className="mono">{d.value}</span><span className="small soft">{d.why}</span><span className="small mute">{d.by && d.by + ', '}{date(d.at)}</span></span><span className="row" style={{ gap: 8, padding: '8px 0' }}><Pill v={d.verdict} /><span className="small">Team: {d.team}</span></span></li>)}</ul>
      </section>}
    </>
  );
}
