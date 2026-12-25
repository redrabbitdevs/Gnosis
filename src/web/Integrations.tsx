import { useEffect, useState, type FormEvent } from 'react';
import type { CollectionRow, ConnectorKind, ConnectView } from '../core/api.ts';
import { TLP, type Tlp } from '../core/tlp.ts';
import { ago, call } from './data.ts';
import { Failed } from './ui.tsx';

export const KIND: Record<ConnectorKind, string> = { 'taxii-in': 'TAXII feed', 'taxii-out': 'TAXII collection', sentinel: 'Microsoft Sentinel', splunk: 'Splunk', elastic: 'Elastic' };
/** Fields for each kind: name, label, hint, and whether it is needed. */
const FIELDS: Record<ConnectorKind, [string, string, string, boolean][]> = {
  'taxii-in': [['url', 'Collection address', 'https://feeds.example.com/api/collections/ID/', true], ['user', 'User name', 'Leave empty to send the key as a token', false], ['secret', 'Password or key', 'Leave empty if the feed is open', false]],
  'taxii-out': [['url', 'Collection address', 'https://share.example.com/api/collections/ID/', true], ['user', 'User name', 'Leave empty to send the key as a token', false], ['secret', 'Password or key', '', true]],
  sentinel: [['tenant', 'Tenant ID', '', true], ['client', 'Application (client) ID', 'Needs the Microsoft Sentinel Contributor role on the workspace', true], ['workspace', 'Workspace ID', 'The ID, not the name', true], ['secret', 'Client secret', '', true]],
  splunk: [['url', 'HTTP Event Collector address', 'https://splunk.example.com:8088', true], ['index', 'Index', 'Leave empty for the default of the token', false], ['secret', 'Token', '', true]],
  elastic: [['url', 'Elasticsearch address', 'https://elastic.example.com:9200', true], ['index', 'Index', 'An ordinary index, not a data stream', true], ['secret', 'API key', 'The encoded form', true]],
};

/** Feeds, tools and keys. Only admins get here, and only where there is a server. */
export function Integrations() {
  const [view, setView] = useState<ConnectView | null>(null);
  const [mine, setMine] = useState<CollectionRow[]>([]);
  const [open, setOpen] = useState<'' | 'tool' | 'key'>('');
  const [kind, setKind] = useState<ConnectorKind>('taxii-in');
  const [token, setToken] = useState('');
  const [error, setError] = useState('');
  const [said, setSaid] = useState('');
  const [busy, setBusy] = useState(false);
  const [sure, setSure] = useState('');
  const run = (method: string, path: string, body?: unknown) => {
    setBusy(true); setError(''); setSaid('');
    return call<ConnectView & { token?: string }>(method, 'integrations' + path, body).then((v) => { setView(v); setSure(''); return v; }, (e) => { setError(e.message); return null; }).finally(() => setBusy(false));
  };
  useEffect(() => { run('GET', ''); call<CollectionRow[]>('GET', 'collections').then((c) => setMine(c.filter((x) => x.access !== 'view')), () => {}); }, []);
  async function add(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = Object.fromEntries(new FormData(e.currentTarget));
    if (await run('POST', '', { ...f, kind, days: Number(f.days) })) { setOpen(''); setSaid(kind === 'taxii-in' ? 'Connected. The first read starts within five minutes.' : 'Connected. Choose Send on a collection to use it.'); }
  }
  async function addKey(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const v = await run('POST', '/tokens', { name: f.get('name'), collection: f.get('collection'), look: f.get('look') === 'on' });
    if (v?.token) { setToken(v.token); setOpen(''); }
  }
  const pick = <label className="field" style={{ flex: '1 1 240px' }}>Save into<select name="collection" required className="input">{mine.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></label>;
  const remove = (key: string, name: string, path: string, text: string) => sure === key
    ? <span className="row"><span className="small">{text}</span><button type="button" className="btn" disabled={busy} onClick={() => run('DELETE', path)}>Remove</button><button type="button" className="btn" onClick={() => setSure('')}>Keep it</button></span>
    : <button type="button" className="btn" aria-label={'Remove ' + name} onClick={() => setSure(key)}>Remove</button>;
  const now = Date.now();
  return (
    <>
      <div className="head"><div><a className="small" href="#/settings">Back to Settings</a><h1>Integrations</h1><p className="lead">Read threat feeds, send verdicts to your security tools, and let them send indicators here.</p></div></div>
      {error && <Failed text={error} />}
      <p role="status">{said}</p>
      <section className="panel stack" aria-label="Feeds and tools">
        <div className="between"><h2>Feeds and tools</h2><button type="button" className="btn" aria-expanded={open === 'tool'} onClick={() => setOpen(open === 'tool' ? '' : 'tool')}>Connect</button></div>
        {open === 'tool' && <form key={kind} className="box stack" aria-label="Connect" onSubmit={add} autoComplete="off">
          <div className="row" style={{ alignItems: 'flex-start', gap: 16 }}>
            <label className="field" style={{ flex: '1 1 240px' }}>What<select className="input" value={kind} onChange={(e) => setKind(e.target.value as ConnectorKind)}>{(Object.keys(KIND) as ConnectorKind[]).map((k) => <option key={k} value={k}>{KIND[k]}{k === 'taxii-in' ? ', read' : ', send'}</option>)}</select></label>
            <label className="field" style={{ flex: '1 1 240px' }}>Name<input name="name" required maxLength={100} className="input" /></label>
          </div>
          <div className="row" style={{ alignItems: 'flex-start', gap: 16 }}>{FIELDS[kind].map(([name, label, hint, must]) => (
            <label className="field" key={name} style={{ flex: '1 1 240px' }}>{label}<input name={name} type={name === 'secret' ? 'password' : 'text'} required={must} className="input" spellCheck={false} autoComplete={name === 'secret' ? 'new-password' : 'off'} aria-describedby={hint ? 'hint-' + name : undefined} />{hint && <small id={'hint-' + name} className="small mute" style={{ overflowWrap: 'anywhere' }}>{hint}</small>}</label>
          ))}</div>
          {kind === 'taxii-in'
            ? <div className="row" style={{ alignItems: 'flex-end', gap: 16 }}>{pick}<label className="field" style={{ flex: '1 1 240px' }}>Start with<select name="days" className="input" defaultValue="30"><option value="1">The last day</option><option value="30">The last 30 days</option><option value="90">The last 90 days</option><option value="365">The last year</option></select></label></div>
            : <label className="field" style={{ maxWidth: 420 }}>Strictest label that may go there<select name="tlp" className="input" defaultValue="TLP:GREEN">{(Object.keys(TLP) as Tlp[]).filter((t) => t !== 'TLP:RED').map((t) => <option key={t}>{t}</option>)}</select></label>}
          <p className="small soft">{kind === 'taxii-in' ? 'Read once an hour. New indicators are saved without a verdict and nobody is asked about them.' : 'Only malicious, exploited, suspicious and team-confirmed indicators go out. TLP:RED never does, and unlabelled collections count as stricter than TLP:CLEAR.'}</p>
          <div className="row"><button className="btn cta" disabled={busy || (kind === 'taxii-in' && !mine.length)}>{busy ? 'Testing' : 'Test and connect'}</button><button type="button" className="btn" onClick={() => setOpen('')}>Cancel</button></div>
        </form>}
        {view && !view.connectors.length && <p className="soft">Nothing is connected yet.</p>}
        {!!view?.connectors.length && <ul className="found">{view.connectors.map((c) => (
          <li key={c.id}><span className="what"><b>{c.name}</b><span className="small soft" style={{ overflowWrap: 'anywhere' }}>{KIND[c.kind]}, {c.place}. {c.kind === 'taxii-in' ? c.into ? `Into ${c.into}.` : 'Its collection was deleted.' : `Up to ${c.tlp}.`}</span>
            {c.kind === 'taxii-in' && <span className={c.failed ? 'small care' : 'small mute'}>{c.last ? `${c.failed ? 'Failed' : 'Read'} ${ago(c.last, now)}. ${c.note}` : 'Not read yet.'}</span>}</span>
            <span className="row" style={{ gap: 8, padding: '8px 0' }}>{c.kind === 'taxii-in' && <button type="button" className="btn" disabled={busy} aria-label={'Read now: ' + c.name} onClick={() => run('POST', `/${c.id}/read`, {})}>Read now</button>}{remove(c.id, c.name, '/' + c.id, c.kind === 'taxii-in' ? 'What it saved stays.' : 'What was sent stays there.')}</span></li>
        ))}</ul>}
      </section>
      <section className="panel stack" aria-label="Keys for sending here">
        <div className="between"><div style={{ flex: '1 1 320px' }}><h2>Keys for sending here</h2><p className="soft">For alerts and automations. A key can only add indicators to one collection. It cannot read anything.</p></div><button type="button" className="btn" aria-expanded={open === 'key'} onClick={() => setOpen(open === 'key' ? '' : 'key')}>New key</button></div>
        {token && <div className="box stack" role="group" aria-label="New key">
          <p><b>Copy this key now.</b> It is not shown again.</p>
          <label className="field">Key<input readOnly className="input mono" value={token} onFocus={(e) => e.target.select()} /></label>
          <pre className="out small" tabIndex={0} aria-label="Example request" style={{ overflow: 'auto', margin: 0 }}>{`POST ${location.origin}/api/ingest\nAuthorization: Bearer ${token.slice(0, 7)}…\nContent-Type: application/json\n\n{"title": "Failed logins", "tlp": "TLP:AMBER", "indicators": ["203.0.113.47"]}`}</pre>
          <p className="small soft">A STIX bundle or any other JSON alert works too. Gnosis then finds the indicators in it.</p>
          <div className="row"><button type="button" className="btn cta" onClick={() => navigator.clipboard.writeText(token).then(() => setSaid('Copied.'), () => setSaid('Copying is blocked here. Select the key instead.'))}>Copy key</button><button type="button" className="btn" onClick={() => setToken('')}>Done</button></div>
        </div>}
        {open === 'key' && (mine.length ? <form className="box stack" aria-label="New key" onSubmit={addKey}>
          <div className="row" style={{ alignItems: 'flex-end', gap: 16 }}><label className="field" style={{ flex: '1 1 240px' }}>Name<input name="name" required maxLength={100} className="input" autoComplete="off" /></label>{pick}</div>
          <label className="tick"><input type="checkbox" name="look" /><span>Look them up<small>Asks sources with the collection owner’s keys and counts toward their limits. Never for TLP:RED</small></span></label>
          <div className="row"><button className="btn cta" disabled={busy}>Make key</button><button type="button" className="btn" onClick={() => setOpen('')}>Cancel</button></div>
        </form> : <p className="soft">Create a collection for it first, on the <a href="#/saved">Saved</a> page.</p>)}
        {view && !view.tokens.length && <p className="soft">No keys yet.</p>}
        {!!view?.tokens.length && <ul className="found">{view.tokens.map((t) => (
          <li key={t.id}><span className="what"><b>{t.name}</b><span className="small soft">Into {t.into}. {t.look ? 'Looked up on arrival.' : 'Saved only.'}</span>{t.stopped && <span className="small care">Stopped, because whoever made it can no longer change the collection.</span>}<span className="small mute">{t.used ? `Last used ${ago(t.used, now)}` : 'Not used yet'}</span></span>
            <span className="row" style={{ gap: 8, padding: '8px 0' }}>{remove(t.id, t.name, '/tokens/' + t.id, 'It stops working at once.')}</span></li>
        ))}</ul>}
      </section>
    </>
  );
}
