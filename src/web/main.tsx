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
import type { Config } from '../core/api.ts';
import { getConfig, PAGES } from './data.ts';
import { LookUp } from './LookUp.tsx';
import { Report } from './Report.tsx';
import { Results } from './Results.tsx';
import { History } from './History.tsx';
import { Saved } from './Saved.tsx';
import { Collection } from './Collection.tsx';
import { Export } from './Export.tsx';
import { Types } from './Types.tsx';
import { Keys } from './Keys.tsx';
import { Settings } from './Settings.tsx';
import { Failed } from './ui.tsx';

const NAV = [['', 'Look up'], ['history', 'History'], ['saved', 'Saved'], ['types', 'Data types'], ['keys', 'API keys'], ['settings', 'Settings']]
  .filter(([p]) => !PAGES || !['history', 'saved', 'keys'].includes(p));
const route = () => location.hash.replace(/^#\/?/, '').split('/');

function App() {
  const [[page, id, more], setRoute] = useState(route);
  const [config, setConfig] = useState<Config | null>(null);
  const [error, setError] = useState('');
  const main = useRef<HTMLElement>(null);
  const load = () => getConfig().then((c) => { setConfig(c); setError(''); }, (e) => setError(e.message));
  useEffect(() => {
    load();
    const moved = () => { setRoute(route()); scrollTo(0, 0); main.current?.focus({ preventScroll: true }); load(); };
    addEventListener('hashchange', moved);
    return () => removeEventListener('hashchange', moved);
  }, []);
  const inside: Record<string, [string, string]> = { lookup: ['', 'Results'], collection: ['saved', 'Collection'], export: [id === 'lookup' ? '' : 'saved', 'Export'] };
  const sub = page === 'report' ? ['', 'Pull from a report'] : PAGES ? undefined : inside[page];
  const at = sub ? sub[0] : NAV.some(([p]) => p === page) ? page : '';
  const title = sub ? sub[1] : NAV.find(([p]) => p === at)![1];
  useEffect(() => { document.title = title + ' | Gnosis'; }, [title]);
  return (
    <>
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); main.current?.focus(); }}>Skip to content</a>
      <header>
        <span className="brand"><svg width="26" height="26" viewBox="0 0 26 26" fill="none" stroke="#00F0FF" strokeWidth="2" aria-hidden="true"><path d="M2 8V2h6M18 2h6v6M24 18v6h-6M8 24H2v-6" /><circle cx="13" cy="13" r="4.5" /><path d="M13 6v2.5M13 17.5V20M6 13h2.5M17.5 13H20" /></svg>Gnosis</span>
        <nav aria-label="Main">{NAV.map(([p, label]) => <a key={p} href={'#/' + p} aria-current={p === at ? 'page' : undefined}>{label}</a>)}</nav>
      </header>
      <main id="main" ref={main} tabIndex={-1} className={sub && page !== 'export' && page !== 'report' ? 'wide' : ''}>
        {!config ? <><h1>{title}</h1>{error ? <Failed text={error} /> : <p role="status">Loading</p>}</>
          : page === 'report' ? <Report config={config} />
          : sub && page === 'lookup' ? <Results key={id} id={id} />
          : sub && page === 'collection' ? <Collection key={id} id={id} />
          : sub ? <Export key={more} from={id === 'lookup' ? 'lookup' : 'collection'} id={more} />
          : at === 'saved' ? <Saved />
          : at === 'history' ? <History />
          : at === 'types' ? <Types />
          : at === 'keys' ? <Keys config={config} onConfig={setConfig} />
          : at === 'settings' ? <Settings config={config} onConfig={setConfig} />
          : <LookUp config={config} />}
      </main>
    </>
  );
}
createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);
