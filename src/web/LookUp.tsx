import { useMemo, useState } from 'react';
import type { Config } from '../core/api.ts';
import { ALIKE, parse, type Choices } from '../core/detect.ts';
import { blocked } from '../core/sources/index.ts';
import type { IocType } from '../core/types.ts';
import { call, haveKeys, offline } from './data.ts';
import { Failed, plural, Shield } from './ui.tsx';

// kept while moving between screens, and gone when the tab closes
let kept = { text: '', choices: {} as Choices };

export function LookUp({ config }: { config: Config }) {
  const [state, set] = useState(kept);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState('');
  const update = (s: typeof kept) => { kept = s; set(s); setError(''); setCopied(''); };
  const { text, choices } = state;
  const off = offline(config);
  const keys = haveKeys(config);
  const { items, duplicates, asks } = useMemo(
    () => parse(text, choices, { hold: config.hold.map((h) => h.value), blocked: (t) => off ? '' : blocked(t, keys) }),
    [text, choices, config],
  );
  const flip = (map: 'flip' | 'full', key: string) => update({ text, choices: { ...choices, [map]: { ...choices[map], [key]: !choices[map]?.[key] } } });
  const types = [...asks.reduce((m, a) => m.set(a.type, (m.get(a.type) ?? 0) + 1), new Map<IocType, number>())];
  const held = items.filter((i) => i.held).length;
  const skipped = items.filter((i) => i.skipped).length;
  const alike = (Object.entries(ALIKE) as [IocType, IocType][]).map(([from, to]) => {
    const on = !!choices.read?.[from];
    return { from, on, now: on ? to : from, other: on ? from : to, n: items.filter((i) => !i.fixed && i.type === (on ? to : from)).length };
  }).filter((a) => a.n);
  const say = (t: IocType) => (t === 'Certificate' ? 'certificate' : t);

  async function go() {
    setBusy(true);
    try {
      const { id } = await call<{ id: string }>('POST', 'lookups', { text, ...choices });
      location.hash = '#/lookup/' + id;
    } catch (e) { setError((e as Error).message); setBusy(false); }
  }
  async function copy() {
    try { await navigator.clipboard.writeText(asks.map((a) => a.value).join('\n')); setCopied('Copied.'); } catch { setCopied('Your browser did not allow copying.'); }
  }
  const things = plural(asks.length, 'indicator');

  return (
    <>
      <div className="head"><div>
        <h1>Look up indicators</h1>
        <p className="lead">Paste one or many, separated any way you like. Types are recognized for you, and defanged text such as hxxp and [.] is fixed.</p>
      </div><a className="btn" href="#/report">Pull from a report</a></div>
      <div className="cols">
        <section className="target stack" style={{ flex: '1 1 440px' }}>
          <h2><label htmlFor="iocs">Indicators</label></h2>
          <textarea id="iocs" spellCheck={false} autoComplete="off" value={text} onChange={(e) => update({ text: e.target.value, choices: { read: choices.read } })} />
          <div className="row">
            {off
              ? <button type="button" className="btn cta big" style={{ flex: '1 1 240px' }} disabled={!asks.length} onClick={copy}>Copy cleaned list</button>
              : <button type="button" className="btn cta big" style={{ flex: '1 1 240px' }} disabled={!asks.length || busy} onClick={go}>{busy ? 'Starting' : 'Look up ' + things}</button>}
            <button type="button" className="btn big" disabled={!text} onClick={() => update({ text: '', choices: {} })}>Clear</button>
          </div>
          <p role="status" className="small mute">{copied || (off ? 'Nothing you paste leaves your browser.' : 'Results appear as each source answers. Large batches wait their turn when a source limits its pace.')}</p>
          {error && <Failed text={error} />}
          {held > 0 && <p className="note"><Shield /><span>{plural(held, 'indicator is', 'indicators are')} held back and will not be sent anywhere. <a href="#/settings">See the list</a></span></p>}
          {off && <div className="box stack" style={{ gap: 8 }}>
            <p><b>Lookups are off, because no helper is connected.</b> {keys.length ? `Your ${plural(keys.length, 'key is', 'keys are')} saved, but a website may not ask most sources by itself.` : 'A website may not ask most sources by itself, so a helper asks for you.'}</p>
            <a href="#/keys">Connect a helper</a>
          </div>}
          {!off && <div className="between small">
            <p className="soft">Asks every source you have a key for. Nothing is submitted for scanning.</p>
            <a href="#/keys">{keys.length ? plural(keys.length, 'key') + ' added' : 'Add your first key'}</a>
          </div>}
        </section>
        <section className="panel stack" aria-label="Detected indicators" style={{ flex: '1.4 1 520px' }}>
          <div aria-live="polite" className="between">
            <h2>{items.length ? `${asks.length} ${off ? 'recognized' : 'to look up'}${skipped ? `, ${skipped} skipped` : ''}` : 'Nothing detected yet'}</h2>
            {duplicates > 0 && <span className="small mute">{plural(duplicates, 'duplicate')} removed</span>}
          </div>
          {types.length > 0 && <div className="row">{types.map(([t, n]) => <span className="count" key={t}>{t}<b>{n}</b></span>)}</div>}
          {alike.map((a) => (
            <div className="box between small" key={a.from} style={{ paddingBlock: 4 }}>
              <span className="soft">{plural(a.n, 'hash', 'hashes')} read as {say(a.now)}</span>
              <button type="button" className="link" onClick={() => update({ text, choices: { ...choices, read: { ...choices.read, [a.from]: !a.on } } })}>Read as {say(a.other)}</button>
            </div>
          ))}
          {items.length > 0 && <ul className="found scroll" tabIndex={0} aria-label="Detected indicators list">
            {items.map((i) => (
              <li key={i.key} className={i.skipped ? 'off' : ''}>
                <span className="type">{i.type}</span>
                <span className="what">
                  <span className="mono">{i.value}</span>
                  {i.note && <span className="tiny">{i.note}</span>}
                  {i.isPrivate && !i.skipped && <button type="button" className="link small" aria-label={(choices.full?.[i.key] ? 'Send only the domain of ' : 'Send full link ') + i.value} onClick={() => flip('full', i.key)}>{choices.full?.[i.key] ? 'Send only the domain' : 'Send full link'}</button>}
                </span>
                {!i.locked && <button type="button" className="link quiet" aria-label={(i.skipped ? 'Include ' : 'Skip ') + i.value} onClick={() => flip('flip', i.key)} style={{ marginRight: 0 }}>{i.skipped ? 'Include' : 'Skip'}</button>}
              </li>
            ))}
          </ul>}
        </section>
      </div>
    </>
  );
}
