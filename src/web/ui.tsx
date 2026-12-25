import { useState, type ReactNode } from 'react';
import type { Verdict } from '../core/types.ts';
import { isTlp, loosens, TLP, type Tlp } from '../core/tlp.ts';
import { SERIOUS } from '../core/verdict.ts';

// one shape per verdict, so it never depends on color alone
const ICON: Record<Verdict | 'All', string> = {
  All: 'M2 4h12M2 8h12M2 12h12',
  Malicious: 'M5.5 1.5h5l4 4v5l-4 4h-5l-4-4v-5zM5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4',
  Exploited: 'M9 1.5L3 9h4.5L7 14.5 13 7H8.5z',
  Suspicious: 'M8 2l6.5 12h-13zM8 6.5v3.5M8 11.8v.4',
  'No detections': 'M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM5 8h6',
  Waiting: 'M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM8 4.5V8l2.5 1.5',
  Unknown: 'M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM6.2 6.3a1.8 1.8 0 1 1 2.7 1.6c-.6.3-.9.6-.9 1.2M8 11.3v.3',
  'No verdict': 'M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM8 7.3v4M8 4.8v.3',
};
export const VERDICTS = SERIOUS;
export const tone = (v: Verdict) => 'v-' + v.replace(' ', '-');

export const Icon = ({ d, size = 16 }: { d: string; size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d} /></svg>
);
export const VerdictIcon = ({ v }: { v: Verdict | 'All' }) => <Icon d={ICON[v]} />;
export const Shield = () => <Icon d="M8 1.5l5.5 2v4c0 3.3-2.3 5.8-5.5 7-3.2-1.2-5.5-3.7-5.5-7v-4zM8 5v3.5M8 10.8v.2" />;
export const Pill = ({ v }: { v: Verdict }) => <span className={`pill ${tone(v)}`}><Icon d={ICON[v]} size={14} />{v}</span>;
export const Chevron = ({ open }: { open: boolean }) => <Icon d={open ? 'M4 10l4-4 4 4' : 'M4 6l4 4 4-4'} />;

/** A titled dropdown. Every group of details uses this one. */
export function Drop({ title, n, start = false, children }: { title: string; n: string; start?: boolean; children: ReactNode }) {
  const [open, setOpen] = useState(start);
  return (
    <section>
      <h3><button type="button" className="drop" aria-expanded={open} onClick={() => setOpen(!open)}><span>{title}</span><span className="n">{n}</span><Chevron open={open} /></button></h3>
      {open && <div className="inside">{children}</div>}
    </section>
  );
}
export const plural = (n: number, one: string, many = one + 's') => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;
export const Failed = ({ text }: { text: string }) => <p role="alert" className="error">{text}</p>;

export const Tag = ({ tlp }: { tlp: Tlp | null }) => tlp ? <span className={'tlp ' + tlp.slice(4, 7).toLowerCase()}>{tlp}</span> : <span className="mute">No label</span>;
/** With a floor, only that label and stricter ones can be picked. */
export const LabelPicker = ({ value, onPick, floor }: { value: Tlp | null; onPick: (t: Tlp | null) => void; floor?: Tlp | null }) => (
  <div className="stack" style={{ gap: 4, maxWidth: 420 }}>
    <label className="field">Sharing label (Traffic Light Protocol)
      <select className="input" value={value ?? ''} onChange={(e) => onPick(isTlp(e.target.value) ? e.target.value : null)}>{!floor && <option value="">No label</option>}{(Object.keys(TLP) as Tlp[]).filter((t) => floor === undefined || !loosens(floor, t)).map((t) => <option key={t}>{t}</option>)}</select>
    </label>
    <p role="status" className="small soft">{value ? TLP[value].means : 'Add one if the information came with a label, or should not travel freely.'}</p>
  </div>
);
