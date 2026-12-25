import { useMemo, useState } from 'react';
import type { Config } from '../core/api.ts';
import { findLabel, pull, type Find } from '../core/report.ts';
import { blocked } from '../core/sources/index.ts';
import { call, haveKeys, offline } from './data.ts';
import { readFile } from './read.ts';
import { Drop, Failed, plural, Tag } from './ui.tsx';

export function Report({ config }: { config: Config }) {
  const [text, setText] = useState('');
  const [picks, setPicks] = useState<Record<string, boolean>>({});
  const [ok, setOk] = useState(false);
  const [file, setFile] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [said, setSaid] = useState('');
  const off = offline(config);
  const keys = haveKeys(config);
  const all = useMemo(() => pull(text, { hold: config.hold.map((h) => h.value), blocked: (t) => off ? '' : blocked(t, keys) }), [text, config]);
  const tlp = useMemo(() => findLabel(text), [text]);
  const red = tlp === 'TLP:RED' && !off;
  const on = (f: Find) => !f.locked && (picks[f.key] ?? !f.out);
  const chosen = all.filter(on);
  const found = all.filter((f) => !f.out);
  const left = all.filter((f) => f.out);
  const change = (t: string) => { setText(t); setPicks({}); setOk(false); setError(''); setSaid(''); };

  async function open(f: File | undefined) {
    if (!f) return;
    setFile(`Reading ${f.name}`); setError('');
    try { change(await readFile(f)); setFile(`Read ${f.name}.`); } catch (e) { setFile(''); setError((e as Error).message); }
  }
  async function go() {
    const list = chosen.map((f) => f.send).join('\n');
    if (off) { try { await navigator.clipboard.writeText(list); setSaid('Copied.'); } catch { setSaid('Your browser did not allow copying.'); } return; }
    setBusy(true);
    try { location.hash = '#/lookup/' + (await call<{ id: string }>('POST', 'lookups', { text: list, tlp })).id; } catch (e) { setError((e as Error).message); setBusy(false); }
  }
  const rows = (list: Find[]) => (
    <ul className="found">{list.map((f) => (
      <li key={f.key} className={on(f) ? '' : 'off'}>
        {f.locked ? <span className="nopick" aria-hidden="true">–</span> : <input type="checkbox" className="check" checked={on(f)} onChange={() => setPicks({ ...picks, [f.key]: !on(f) })} aria-label={(off ? 'Copy ' : 'Look up ') + f.value} />}
        <span className="what"><span className="between" style={{ gap: '2px 12px' }}><span className="mono">{f.value}</span><span className="tiny mute">{f.type}</span></span><span className="tiny">{f.about}</span></span>
      </li>
    ))}</ul>
  );
  return (
    <>
      <div className="head"><div>
        <a href="#/" className="small" style={{ alignSelf: 'flex-start' }}>Back to Look up</a>
        <h1>Pull indicators from a report</h1>
        <p className="lead">Paste an email or article, or choose a file. Gnosis finds what is worth looking up and leaves out the rest.</p>
      </div></div>
      <div className="cols">
        <section className="target stack" style={{ flex: '1 1 440px', alignSelf: 'flex-start' }}>
          <h2><label htmlFor="report">Report text</label></h2>
          <textarea id="report" spellCheck={false} autoComplete="off" value={text} onChange={(e) => { change(e.target.value); setFile(''); }} />
          <label className="field">Or choose a file<input type="file" className="input file" accept=".pdf,.docx,.docm,.eml,.html,.htm,.txt,.md,.csv,.log,.json,.xml" onChange={(e) => { open(e.target.files?.[0]); e.target.value = ''; }} /></label>
          <p role="status" className="small soft">{file || 'PDF, Word, email, web page or text, up to 20 MB.'}</p>
          {error && <Failed text={error} />}
          <p className="small mute">The report stays in your browser. {off ? 'Nothing is sent anywhere.' : 'Only the indicators you choose are looked up.'}</p>
        </section>
        <section className="panel stack" aria-label="Found indicators" style={{ flex: '1.4 1 520px', alignSelf: 'flex-start' }}>
          <h2 aria-live="polite">{found.length ? `${plural(found.length, 'indicator')} found` : text ? 'No indicators found' : 'Nothing to read yet'}</h2>
          {tlp && <div className="row"><Tag tlp={tlp} /><span className="small soft">{red ? 'Looking these up tells outside sources about them.' : 'Anything you save from this report gets the same label.'}</span></div>}
          {found.length > 0 && rows(found)}
          {left.length > 0 && <Drop key={String(!found.length)} title="Left out" start={!found.length} n={plural(left.length, 'item')}>{rows(left)}</Drop>}
          {red && <label className="tick danger"><input type="checkbox" checked={ok} onChange={() => setOk(!ok)} /><span>Whoever shared this allows it to be looked up.</span></label>}
          {all.length > 0 && <button type="button" className="btn cta big" disabled={!chosen.length || busy || (red && !ok)} onClick={go}>{busy ? 'Starting' : (off ? 'Copy ' : 'Look up ') + plural(chosen.length, 'indicator')}</button>}
          <p role="status">{said}</p>
        </section>
      </div>
    </>
  );
}
