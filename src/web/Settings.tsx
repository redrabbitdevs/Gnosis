import { useRef, useState, type FormEvent } from 'react';
import type { Config } from '../core/api.ts';
import { parse } from '../core/detect.ts';
import { heldBy } from '../core/net.ts';
import { addHold, dropHold, PAGES } from './data.ts';
import { useMe } from './me.ts';
import { Backup } from './Helper.tsx';
import { Safety } from './Safety.tsx';
import { Failed, plural } from './ui.tsx';

/** Shows whether the list would hold something back, without looking it up. */
function Try({ hold }: { hold: string[] }) {
  const [text, setText] = useState('');
  const c = text.trim() ? parse(text, {}, { hold, blocked: () => '' }).items[0] : undefined;
  const by = c ? heldBy(hold, c.value) : '';
  return (
    <div className="box row" style={{ alignItems: 'flex-end', gap: 16 }}>
      <label className="field" style={{ flex: '1 1 240px' }}>Would this be held back?<input className="input" value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} autoComplete="off" /></label>
      <p role="status" style={{ flex: '1 1 240px', minHeight: 44, display: 'flex', alignItems: 'center' }}>{!text.trim() ? '' : by ? `Yes, by ${by}.` : !c || c.type === 'Unknown' ? 'That is not an indicator.' : c.locked ? 'Yes. Private addresses and internal names are never sent.' : 'No, it can be looked up.'}</p>
    </div>
  );
}

export function Settings({ config, onConfig }: { config: Config; onConfig: (c: Config) => void }) {
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  const { admin } = useMe();
  const first = useRef<HTMLInputElement>(null);
  async function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const f = new FormData(form);
    try {
      onConfig(await addHold(String(f.get('value')), String(f.get('why'))));
      setSaid(`Added ${f.get('value')}.`); setError(''); form.reset(); first.current?.focus();
    } catch (x) { setError((x as Error).message); setSaid(''); }
  }
  async function drop(value: string) {
    try { onConfig(await dropHold(value)); setSaid(`Removed ${value}. It can be looked up again.`); setError(''); first.current?.focus(); } catch (x) { setError((x as Error).message); }
  }
  return (
    <>
      <div className="head"><div><h1>Settings</h1>{PAGES && <p className="lead">Everything is kept in this browser, on this device.</p>}</div></div>
      <section className="panel between">
        <div style={{ flex: '1 1 320px' }}><h2>Verdict rules</h2><p className="soft">How many sources must agree, how far each one is trusted, how long reports count, and how often the result matches your team’s verdicts.</p></div>
        <a className="btn" href="#/rules">Open verdict rules</a>
      </section>
      {!PAGES && admin && <section className="panel between">
        <div style={{ flex: '1 1 320px' }}><h2>Integrations</h2><p className="soft">Read TAXII feeds, send verdicts to Microsoft Sentinel, Splunk or Elastic, and let them send indicators here.</p></div>
        <a className="btn" href="#/integrations">Open integrations</a>
      </section>}
      <section className="panel stack">
        <div><h2>Never look up</h2><p className="soft">Anything here stays inside Gnosis. No source is ever told about it. A domain covers everything under it, and a range covers every address in it. Private addresses are always held back. Anyone who can look things up can add an entry, and only admins can remove one.</p></div>
        <form className="row" style={{ alignItems: 'flex-end', gap: 16 }} onSubmit={add}>
          <label className="field" style={{ flex: '2 1 240px' }}>Domain, address, range or exact value<input ref={first} name="value" required className="input" spellCheck={false} autoComplete="off" aria-invalid={!!error} /></label>
          <label className="field" style={{ flex: '2 1 240px' }}>Why (optional)<input name="why" maxLength={200} className="input" autoComplete="off" /></label>
          <button className="btn cta">Add to the list</button>
        </form>
        {error && <Failed text={error} />}
        <p role="status" className="small soft">{said || (config.hold.length ? plural(config.hold.length, 'entry', 'entries') : 'Nothing on the list yet. Your own domains and address ranges are a good start.')}</p>
        {config.hold.length > 0 && <Try hold={config.hold.map((h) => h.value)} />}
        {config.hold.length > 0 && <ul className="found">{config.hold.map((h) => (
          <li key={h.value}><span className="what"><span className="mono">{h.value}</span>{h.why && <span className="small soft">{h.why}</span>}</span>{admin && <button type="button" className="link quiet" style={{ marginRight: 0 }} aria-label={'Remove ' + h.value} onClick={() => drop(h.value)}>Remove</button>}</li>
        ))}</ul>}
      </section>
      <Safety />
      {PAGES && <Backup onConfig={onConfig} />}
    </>
  );
}
