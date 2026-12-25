import '@fontsource/geist/latin-400.css';
import '@fontsource/geist/latin-500.css';
import '@fontsource/geist/latin-600.css';
import '@fontsource/geist/latin-700.css';
import '@fontsource/geist-mono/latin-400.css';
import '@fontsource/geist-mono/latin-600.css';
import '@fontsource/chakra-petch/latin-600.css';
import '@fontsource/chakra-petch/latin-700.css';
import './style.css';
import { StrictMode, useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import type { Config, SessionView } from '../core/api.ts';
import { call, getConfig, PAGES } from './data.ts';
import { LookUp } from './LookUp.tsx';
import { Report } from './Report.tsx';
import { Results } from './Results.tsx';
import { History } from './History.tsx';
import { Saved } from './Saved.tsx';
import { Collection } from './Collection.tsx';
import { Related } from './Related.tsx';
import { Graph } from './Graph.tsx';
import { Health } from './Health.tsx';
import { Rules } from './Rules.tsx';
import { Import } from './Import.tsx';
import { Integrations } from './Integrations.tsx';
import { Export } from './Export.tsx';
import { Types } from './Types.tsx';
import { Keys } from './Keys.tsx';
import { Settings } from './Settings.tsx';
import { Account } from './Account.tsx';
import { Session } from './me.ts';
import { SignIn } from './SignIn.tsx';
import { Team } from './Team.tsx';
import { Failed } from './ui.tsx';

const NAV = [['', 'Look up'], ['history', 'History'], ['saved', 'Saved'], ['types', 'Data types'], ['keys', 'API keys'], ['team', 'Team'], ['settings', 'Settings']]
  .filter(([p]) => !PAGES || p !== 'team');
const ALONE: SessionView = { on: false, me: null, sso: false, passwords: true };
const route = () => location.hash.replace(/^#\/?/, '').split('/');

function App() {
  const [[page, id, more], setRoute] = useState(route);
  const [session, setSession] = useState<SessionView | null>(PAGES ? ALONE : null);
  const [config, setConfig] = useState<Config | null>(null);
  const [error, setError] = useState('');
  const main = useRef<HTMLElement>(null);
  const load = async () => {
    try {
      const s = PAGES ? ALONE : await call<SessionView>('GET', 'session');
      setSession(s);
      if (!s.on || s.me) setConfig(await getConfig());
      setError('');
    } catch (e) { setError((e as Error).message); }
  };
  useEffect(() => {
    load();
    const moved = () => { setRoute(route()); scrollTo(0, 0); main.current?.focus({ preventScroll: true }); load(); };
    const out = () => { setConfig(null); setSession((s) => s && { ...s, me: null }); };
    addEventListener('hashchange', moved);
    addEventListener('gnosis-out', out);
    return () => { removeEventListener('hashchange', moved); removeEventListener('gnosis-out', out); };
  }, []);
  const role = session?.on ? session.me?.role ?? 'Viewer' : 'Admin';
  const nav = NAV.filter(([p]) => (role !== 'Viewer' || ['saved', 'types'].includes(p)) && (p !== 'team' || role === 'Admin'));
  const inside: Record<string, [string, string]> = { lookup: ['', 'Results'], related: ['', 'Related indicators'], collection: ['saved', 'Collection'], graph: ['saved', 'Connections'], export: [id === 'lookup' ? '' : 'saved', 'Export'], account: ['account', 'Your account'] };
  const sub = page === 'connect' && PAGES ? ['keys', 'API keys'] : page === 'health' && role !== 'Viewer' ? ['keys', 'Source health'] : page === 'rules' && role !== 'Viewer' ? ['settings', 'Verdict rules'] : page === 'import' && role !== 'Viewer' ? ['saved', 'Import a STIX file'] : page === 'integrations' && role === 'Admin' && !PAGES ? ['settings', 'Integrations'] : page === 'report' && role !== 'Viewer' ? ['', 'Pull from a report'] : page === 'account' && !session?.on ? undefined : inside[page];
  const at = sub ? sub[0] : nav.some(([p]) => p === page) ? page : nav[0][0];
  const title = sub ? sub[1] : nav.find(([p]) => p === at)![1];
  const gate = !!session?.on && !session.me || (page === 'join' && !!session);
  useEffect(() => { if (!gate) document.title = title + ' | Gnosis'; }, [title, gate]);
  const enter = () => { if (page === 'join' || page === 'sign-in') location.hash = '#/'; else load(); };
  return (
    <Session.Provider value={session ?? ALONE}>
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); main.current?.focus(); }}>Skip to content</a>
      <header>
        <span className="brand"><svg width="26" height="26" viewBox="0 0 26 26" fill="none" stroke="#00F0FF" strokeWidth="2" aria-hidden="true"><path d="M2 8V2h6M18 2h6v6M24 18v6h-6M8 24H2v-6" /><circle cx="13" cy="13" r="4.5" /><path d="M13 6v2.5M13 17.5V20M6 13h2.5M17.5 13H20" /></svg>Gnosis</span>
        {!gate && session && <nav aria-label="Main">{nav.map(([p, label]) => <a key={p} href={'#/' + p} aria-current={p === at ? 'page' : undefined}>{label}</a>)}{session.me && <a href="#/account" aria-current={at === 'account' ? 'page' : undefined} aria-label={'Your account, ' + session.me.name}>{session.me.name}</a>}</nav>}
      </header>
      <main id="main" ref={main} tabIndex={-1} className={sub && ['lookup', 'collection', 'graph'].includes(page) && !gate ? 'wide' : ''}>
        {gate ? <SignIn key={page + id} session={session} token={page === 'join' ? id : undefined} problem={page === 'sign-in' ? decodeURIComponent(id ?? '') : undefined} onDone={enter} />
          : !config || !session ? <><h1>{title}</h1>{error ? <Failed text={error} /> : <p role="status">Loading</p>}</>
          : page === 'connect' && sub ? <Keys config={config} onConfig={setConfig} connect={[decodeURIComponent(id ?? ''), decodeURIComponent(more ?? '')]} />
          : page === 'health' && sub ? <Health />
          : page === 'rules' && sub ? <Rules />
          : page === 'import' && sub ? <Import config={config} />
          : page === 'integrations' && sub ? <Integrations />
          : page === 'report' && sub ? <Report config={config} />
          : page === 'account' && sub ? <Account session={session} reload={load} />
          : sub && page === 'lookup' ? <Results key={id} id={id} />
          : sub && page === 'related' ? <Related key={id + more} id={id} pos={more} />
          : sub && page === 'graph' ? <Graph key={id} id={id} />
          : sub && page === 'collection' ? <Collection key={id} id={id} />
          : sub ? <Export key={more} from={id === 'lookup' ? 'lookup' : 'collection'} id={more} />
          : at === 'saved' ? <Saved />
          : at === 'history' ? <History />
          : at === 'types' ? <Types />
          : at === 'keys' ? <Keys config={config} onConfig={setConfig} />
          : at === 'team' ? <Team session={session} reload={load} />
          : at === 'settings' ? <Settings config={config} onConfig={setConfig} />
          : <LookUp config={config} />}
      </main>
    </Session.Provider>
  );
}
createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);
