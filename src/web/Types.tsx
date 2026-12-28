import { ALL, SOURCES } from '../core/sources/index.ts';
import type { IocType } from '../core/types.ts';

const TYPES: [IocType, string, string][] = [
  ['IPv4', '203.0.113.47', 'Abuse reports, scanner results, open ports, network owner'],
  ['IPv6', '2001:db8::1', 'Abuse reports, scanner results, open ports, network owner'],
  ['IP range', '203.0.113.0/24', 'Which addresses in it were reported, network owner'],
  ['Domain', 'login-update.example', 'Scanner results, malware listings, registration'],
  ['URL', 'https://login-update.example/a.zip', 'Scanner results, malware listings, whether it is online'],
  ['Email', 'billing@login-update.example', 'The same as for its domain. The address itself is only sent to Have I Been Pwned, if it has a key'],
  ['MD5', 'd41d8cd98f00b204e9800998ecf8427e', 'Scanner results, malware family, file type'],
  ['SHA-1', 'da39a3ee5e6b4b0d3255bfef95601890afd80709', 'Scanner results, malware family, file type'],
  ['SHA-256', 'e3b0c44298fc1c149afbf4c8996fb924\u2026', 'Scanner results, malware family, file type'],
  ['CVE', 'CVE-2021-44228', 'Whether it is exploited, how likely that is, and how severe it is'],
  ['SHA-512', 'cf83e1357eefb8bdf1542850d66d8007\u2026', 'Sandbox reports'],
  ['imphash', 'imphash:f34d5f2d4577ed6d9ceec516c1f5a744', 'Files that share it'],
  ['TLSH', 'T1A5C1D2\u2026', 'Similar files'],
  ['Certificate', 'cert:9f2b61c04d7a83e5\u2026', 'Names on it, issuer, dates'],
  ['ASN', 'AS64500', 'Who runs the network'],
  ['Package', 'pkg:npm/left-pad@1.3.0', 'Whether it is malicious, and its known weaknesses'],
  ['Advisory', 'GHSA-jfh8-c2jp-5v3q', 'Affected packages, and whether it is malware'],
  ['Wallet', 'bc1qar0srrr7xfkvy5l643lydnw9re59gtzz\u2026', 'Scam reports'],
];
export function Types() {
  const sources = (t: IocType) => SOURCES.filter((s) => s.types.includes(t) || (t === 'Email' && s.types.includes('Domain'))).map((s) => s.name).join(', ');
  return (
    <>
      <div className="head"><div><h1>Data types</h1><p className="lead">What you can paste, which sources are asked, and what comes back. An MD5 and an imphash look alike, and so do a SHA-256 and a certificate. You can switch those, or write a prefix.</p></div></div>
      <div className="panel tpanel">
        <table role="table">
          <thead role="rowgroup"><tr role="row">{[['Type', 14], ['Example', 30], ['Sources asked', 26], ['What comes back', 30]].map(([h, w]) => <th key={h} role="columnheader" scope="col" style={{ width: w + '%' }}>{h}</th>)}</tr></thead>
          <tbody role="rowgroup">{TYPES.map(([t, example, back]) => (
            <tr role="row" key={t}>
              <th role="rowheader" scope="row" style={{ fontWeight: 600 }}>{t}</th>
              <td role="cell" data-label="Example"><span className="mono">{example}</span></td>
              <td role="cell" data-label="Sources asked">{sources(t) || <span className="mute">{ALL.some((s) => s.types.includes(t)) ? 'Needs the Gnosis script' : 'None yet'}</span>}</td>
              <td role="cell" data-label="What comes back">{back || <span className="mute">Recognized only, for now</span>}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
    </>
  );
}
