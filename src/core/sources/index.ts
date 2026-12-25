import type { IocType, KeyId, Source } from '../types.ts';
import { virustotal } from './virustotal.ts';
import { abuseipdb } from './abuseipdb.ts';
import { bazaar, threatfox, urlhaus } from './abusech.ts';
import { epss, kev } from './cve.ts';

export const SOURCES: Source[] = [threatfox, urlhaus, bazaar, virustotal, abuseipdb, kev, epss];
export const sourceById = (id: string) => SOURCES.find((s) => s.id === id);

export interface KeyInfo { name: string; perMinute: number; perDay: number; signUp: string }
/** Starting limits for a free key. The daily one can be changed for each key. */
export const KEYS: Record<KeyId, KeyInfo> = {
  virustotal: { name: 'VirusTotal', perMinute: 4, perDay: 500, signUp: 'https://www.virustotal.com/gui/join-us' },
  abusech: { name: 'abuse.ch', perMinute: 60, perDay: 5000, signUp: 'https://auth.abuse.ch/' },
  abuseipdb: { name: 'AbuseIPDB', perMinute: 60, perDay: 1000, signUp: 'https://www.abuseipdb.com/register' },
};
export const isKeyId = (s: string): s is KeyId => Object.hasOwn(KEYS, s);

/** Why a type cannot be looked up with these keys, or '' if at least one source can take it. */
export function blocked(type: IocType, have: KeyId[]): string {
  const able = SOURCES.filter((s) => s.types.includes(type));
  if (!able.length) return 'Recognized, but no source covers it yet';
  if (able.some((s) => !s.key || have.includes(s.key))) return '';
  const names = [...new Set(able.map((s) => KEYS[s.key!].name))];
  return `Add a key for ${names.length > 1 ? names.slice(0, -1).join(', ') + ' or ' + names.at(-1) : names[0]} to look this up`;
}
