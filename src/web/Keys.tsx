import { useState, type FormEvent } from 'react';
import type { Config, KeySlot } from '../core/api.ts';
import { ALL, KEYS, SOURCES } from '../core/sources/index.ts';
import type { KeyId } from '../core/types.ts';
import { call, PAGES, usable } from './data.ts';
import { useMe } from './me.ts';
import { Failed } from './ui.tsx';

type Slot = 'shared' | 'mine';
const WHO: Record<Slot, string> = { shared: 'Shared key', mine: 'My key' };

export function Keys({ config, onConfig }: { config: Config; onConfig: (c: Config) => void }) {
  const [form, setForm] = useState<{ id: KeyId; slot: Slot } | null>(null);
  const [removing, setRemoving] = useState('');
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  const { admin } = useMe();
  const now = form && config.keys[form.id][form.slot];

  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const key = String(f.get('key')).trim();
    if (!key && !now) return setError('Paste the key first.');
    try {
      onConfig(await call('PUT', `keys/${form!.id}/${form!.slot}`, { perDay: Number(f.get('perDay')), ...(key ? { key } : {}) }));
      setSaid(`${KEYS[form!.id].name} saved.`); setForm(null); setError('');
    } catch (x) { setError((x as Error).message); }
  }
  async function remove(id: KeyId, slot: Slot) {
    if (removing !== id + slot) return setRemoving(id + slot);
    try { onConfig(await call('DELETE', `keys/${id}/${slot}`)); setSaid(`${KEYS[id].name} removed.`); } catch (x) { setError((x as Error).message); }
    setRemoving('');
  }
  const cell = (id: KeyId, slot: Slot, s: KeySlot | null) => (
    <td role="cell" data-label={WHO[slot]}>
      <span className={s ? 'mono' : 'mute'} style={{ display: 'block' }}>{!s ? 'None' : '\u2022\u2022\u2022\u2022 ' + s.last4}</span>
      {(slot === 'mine' || (admin && !PAGES)) && <span className="row" style={{ gap: '0 20px' }}>
        {usable(id) && <button type="button" className="link small" aria-label={`${s ? 'Change' : 'Add'} ${KEYS[id].name}, ${WHO[slot].toLowerCase()}`} onClick={() => { setForm({ id, slot }); setError(''); setSaid(''); setRemoving(''); }}>{s ? 'Change' : 'Add'}</button>}
        {s && <button type="button" className="link small quiet" aria-label={`${removing === id + slot ? 'Really remove' : 'Remove'} ${KEYS[id].name}, ${WHO[slot].toLowerCase()}`} onClick={() => remove(id, slot)}>{removing === id + slot ? 'Really remove' : 'Remove'}</button>}
      </span>}
    </td>
  );
  return (
    <>
      <div className="head"><div><h1>API keys</h1><p className="lead">{PAGES ? 'Add your own keys. A source without one is off.' : 'Add shared keys for everyone, your own keys, or both. Your own key is used first. A source with neither is off.'}</p></div><a className="btn" href="#/health">Source health</a></div>
      {form && <form className="target stack" key={form.id + form.slot} onSubmit={save} autoComplete="off">
        <h2>{KEYS[form.id].name}, {WHO[form.slot].toLowerCase()}</h2>
        <div className="row" style={{ alignItems: 'flex-end', gap: 16 }}>
          <label className="field" style={{ flex: '2 1 280px' }}>{now ? 'New key (leave empty to keep the current one)' : 'Key'}<input name="key" type="password" className="input" autoComplete="off" autoFocus /></label>
          <label className="field" style={{ flex: '1 1 160px' }}>Daily limit<input name="perDay" type="number" min={1} required className="input" defaultValue={now?.perDay ?? KEYS[form.id].perDay} /></label>
          <span className="row"><button className="btn cta">Save key</button><button type="button" className="btn" onClick={() => setForm(null)}>Cancel</button></span>
        </div>
        <p className="small soft">Gnosis stops asking when the daily limit is reached. The number filled in is the usual one for a free key, so raise it if your plan allows more.</p>
      </form>}
      {error && <Failed text={error} />}
      <p role="status" className="soft" style={{ minHeight: 22 }}>{said}</p>
      <div className="panel tpanel">
        <table role="table">
          <thead role="rowgroup"><tr role="row">{(PAGES ? [['Source', 36], ['My key', 26], ['Lookups use', 20], ['Used today', 18]] as const : [['Source', 32], ['Shared key', 20], ['My key', 20], ['Lookups use', 14], ['Used today', 14]] as const).map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
          <tbody role="rowgroup">{(Object.keys(KEYS) as KeyId[]).filter((id) => usable(id) || config.keys[id].mine).map((id) => {
            const { shared, mine } = config.keys[id];
            const use = mine ?? shared;
            const names = ALL.filter((s) => s.key === id).map((s) => s.name);
            return (
              <tr role="row" key={id}>
                <th role="rowheader" scope="row"><span style={{ display: 'block', fontWeight: 600 }}>{KEYS[id].name}</span>{names.length > 1 && <span className="tiny mute" style={{ display: 'block' }}>One key for {names.join(', ')}</span>}{KEYS[id].note && <span className="tiny mute" style={{ display: 'block' }}>{KEYS[id].note}</span>}<a className="tiny" href={KEYS[id].signUp} target="_blank" rel="noopener noreferrer" aria-label={`Get a key: ${KEYS[id].name}, new tab`}>Get a key</a></th>
                {!PAGES && cell(id, 'shared', shared)}
                {cell(id, 'mine', mine)}
                <td role="cell" data-label="Lookups use">{!usable(id) ? 'Not on this site' : mine ? 'My key' : shared ? 'Shared key' : SOURCES.some((s) => s.key === id && s.optional) ? 'No key' : 'Off'}</td>
                <td role="cell" data-label="Used today">{use ? `${use.used.toLocaleString('en-US')} of ${use.perDay.toLocaleString('en-US')}` : '0'}</td>
              </tr>
            );
          })}</tbody>
        </table>
      </div>
      <p className="soft small">Always on, with no key needed: {SOURCES.filter((s) => !s.key || s.optional).map((s) => s.name).join(', ')}. {PAGES ? 'Your keys stay in this browser, unencrypted, and are only sent to the source they belong to.' : 'Keys are encrypted on this server, and only the last four characters are ever shown.'}</p>
      {PAGES && <OnComputer />}
    </>
  );
}

const RUN = 'docker build -t gnosis https://github.com/redrabbitdevs/Gnosis.git#main && docker run -d --name gnosis --restart unless-stopped -p 127.0.0.1:8080:8080 -v gnosis:/data gnosis';
/** The way to the sources that a website may not ask. */
function OnComputer() {
  const [said, setSaid] = useState('');
  const names = ALL.filter((s) => !SOURCES.includes(s)).map((s) => s.name);
  return (
    <section className="panel stack" aria-labelledby="on-computer">
      <div><h2 id="on-computer">Ask every source</h2><p className="soft">These do not answer websites, only Gnosis on your computer: {names.join(', ')}.</p></div>
      <p>With <a href="https://docs.docker.com/get-started/get-docker/" target="_blank" rel="noopener noreferrer">Docker<span className="sr"> (opens in a new tab)</span></a> installed, run this once. Then open <span className="mono">http://localhost:8080</span> and add your keys there.</p>
      <div className="row" style={{ alignItems: 'flex-start' }}><code className="box mono" style={{ flex: '1 1 300px', overflowWrap: 'anywhere' }}>{RUN}</code>
        <button type="button" className="btn" onClick={() => navigator.clipboard.writeText(RUN).then(() => setSaid('Copied.'), () => setSaid('Copying is blocked here. Select the command instead.'))}>Copy command</button></div>
      <p role="status" className="small soft">{said}</p>
    </section>
  );
}
