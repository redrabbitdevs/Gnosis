import { useState, type FormEvent } from 'react';
import type { Config } from '../core/api.ts';
import { call } from './data.ts';
import { Failed } from './ui.tsx';

/** The connection to the helper that asks the sources. Pages version only. */
export function Helper({ config, onConfig, connect }: { config: Config; onConfig: (c: Config) => void; connect?: string[] }) {
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  const [busy, setBusy] = useState(false);
  const act = async (go: () => Promise<Config>, done: string) => {
    setBusy(true); setError(''); setSaid('');
    // the code is taken out of the address, so it does not stay in the browser history
    try { onConfig(await go()); setSaid(done); if (connect) history.replaceState(null, '', '#/keys'); } catch (e) { setError((e as Error).message); }
    setBusy(false);
  };
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    act(() => call('PUT', 'helper', { address: String(f.get('address')).trim(), invite: f.get('invite') }), 'Connected.');
  }
  return (
    <section className={config.helper ? 'panel stack' : 'target stack'}>
      <div><h2>Helper</h2><p className="soft">{config.helper ? <>Connected to <span className="mono">{config.helper}</span>. Every question to a source goes through it.</> : 'Browsers may not ask most sources directly, so a small helper asks for you. Use the invite link from whoever runs it, or type its details.'}</p></div>
      {config.helper && !connect ? <div className="row"><button type="button" className="btn" disabled={busy} onClick={() => act(() => call('DELETE', 'helper'), 'Disconnected.')}>Disconnect</button></div>
        : <form className="row" style={{ alignItems: 'flex-end', gap: 16 }} onSubmit={save} autoComplete="off">
          <label className="field" style={{ flex: '2 1 280px' }}>Address<input name="address" required className="input" spellCheck={false} defaultValue={connect?.[0]} /></label>
          <label className="field" style={{ flex: '1 1 220px' }}>Invite code<input name="invite" type="password" required className="input" autoComplete="off" defaultValue={connect?.[1]} /></label>
          <button className="btn cta" disabled={busy}>{busy ? 'Connecting' : 'Connect'}</button>
        </form>}
      {error && <Failed text={error} />}
      <p role="status" className="small soft">{said}</p>
      {!config.helper && <p className="small">Nobody runs one yet? <a href="https://github.com/redrabbitdevs/Gnosis#github-pages-version" target="_blank" rel="noopener noreferrer">How to set up a helper<span className="sr"> (opens in a new tab)</span></a></p>}
    </section>
  );
}

export function Backup({ onConfig }: { onConfig: (c: Config) => void }) {
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  const [sure, setSure] = useState<File | null>(null);
  async function save() {
    try {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([await call<Uint8Array<ArrayBuffer>>('GET', 'backup')]));
      a.download = `gnosis-${new Date().toISOString().slice(0, 10)}.db`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
      setSaid('Saved to your downloads.'); setError('');
    } catch (e) { setError((e as Error).message); }
  }
  async function restore(f: File) {
    setSure(null);
    try { onConfig(await call('PUT', 'backup', await f.arrayBuffer())); setSaid(`Restored ${f.name}.`); setError(''); } catch (e) { setError((e as Error).message); setSaid(''); }
  }
  return (
    <section className="panel stack">
      <div><h2>Backup</h2><p className="soft">Clearing your browser data deletes everything here. A backup also moves it to another browser. It holds your lookups, collections and never look up list, but no keys.</p></div>
      <div className="row" style={{ alignItems: 'flex-end', gap: 16 }}><button type="button" className="btn" onClick={save}>Download a backup</button>
        <label className="field">Restore a backup<input type="file" className="input file" accept=".db" onChange={(e) => { setSure(e.target.files?.[0] ?? null); e.target.value = ''; }} /></label></div>
      {sure && <div className="box between"><span>Replace everything here with {sure.name}?</span><span className="row"><button type="button" className="btn" onClick={() => restore(sure)}>Replace</button><button type="button" className="btn" onClick={() => setSure(null)}>Cancel</button></span></div>}
      {error && <Failed text={error} />}
      <p role="status" className="small soft">{said}</p>
    </section>
  );
}
