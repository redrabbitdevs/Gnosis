/** Traffic Light Protocol 2.0, https://www.first.org/tlp/ */
export type Tlp = 'TLP:RED' | 'TLP:AMBER+STRICT' | 'TLP:AMBER' | 'TLP:GREEN' | 'TLP:CLEAR';
export const TLP: Record<Tlp, { means: string; stix: string }> = {
  'TLP:RED': { means: 'Only the named people who received it. Nobody else, not even in your team.', stix: 'e828b379-4e03-4974-9ac4-e53a884c97c1' },
  'TLP:AMBER+STRICT': { means: 'Your organization only, for people who need to know.', stix: '939a9414-2ddd-4d32-a0cd-375ea402b003' },
  'TLP:AMBER': { means: 'Your organization and its clients, for people who need to know.', stix: '55d920b0-5e8b-4f79-9ee9-91f868d9b421' },
  'TLP:GREEN': { means: 'Your wider security community, but not public channels.', stix: 'bab4a63c-aed9-4cf5-a766-dfca5abac2bb' },
  'TLP:CLEAR': { means: 'Anyone. No limit on sharing.', stix: '94868c89-83c2-464b-929b-a1a8aa3c8487' },
};
export const isTlp = (v: unknown): v is Tlp => typeof v === 'string' && Object.hasOwn(TLP, v);
/** Reads a label however another tool writes it: "tlp:red", "Red", "AMBER_STRICT", or TheHive's numbers. */
export function tlpOf(v: unknown): Tlp | null {
  // TheHive 4 stops at 3 for red, and 5 uses 3 for amber+strict, so 3 is read as the stricter one
  if (typeof v === 'number') return (['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:RED', 'TLP:RED'] as const)[v] ?? null;
  if (typeof v !== 'string' || v.length > 40) return null;
  const say = v.toUpperCase().replace(/^\W*TLP(?:\W|_)*(?:V?[12](?:\.0)?(?:\W|_)+)?/, '').replace(/[^A-Z]+/g, ' ').trim().replace('WHITE', 'CLEAR').replace(/^AMBER ?STRICT$/, 'AMBER+STRICT');
  return isTlp('TLP:' + say) ? 'TLP:' + say as Tlp : null;
}
const STRICT = Object.keys(TLP) as Tlp[];
/** Whether adding something labelled `from` means `to` has to become stricter. Without a label counts as stricter than CLEAR, and looser than the rest. */
export const raises = (from: Tlp | null, to: Tlp | null): from is Tlp =>
  !!from && (to ? STRICT.indexOf(from) < STRICT.indexOf(to) : from !== 'TLP:CLEAR');
/** The stricter of two. */
export const stricter = (a: Tlp | null, b: Tlp | null): Tlp | null => (raises(a, b) || !b ? a : b);
/** Whether going from one label to the other lets more people see it. */
export const loosens = (was: Tlp | null, now: Tlp | null): boolean => (was ? raises(was, now) : now === 'TLP:CLEAR');
