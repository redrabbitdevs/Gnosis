export type IocType =
  | 'IPv4' | 'IPv6' | 'IP range' | 'ASN' | 'Domain' | 'URL' | 'Email'
  | 'MD5' | 'SHA-1' | 'SHA-256' | 'SHA-512' | 'imphash' | 'TLSH' | 'Certificate'
  | 'CVE' | 'Advisory' | 'Package' | 'Wallet';

export interface Ioc { type: IocType; value: string }

/** Every source answers in the same words, whatever it calls things itself. */
export type Status = 'Flagged' | 'Not flagged' | 'No record' | 'Info' | 'No answer';

export type ScannerKind = 'Malicious' | 'Suspicious' | 'Clean' | 'No opinion';
export interface Scanner { name: string; kind: ScannerKind; result: string }

export interface Related { value: string; how: string }
export interface Answer {
  status: Status;
  /** The source's own measure, such as "11 of 94 scanners". */
  summary: string;
  note?: string;
  facts?: [string, string][];
  scanners?: Scanner[];
  /** An exact listing, or enough scanners, to be malicious without a second source. */
  strong?: boolean;
  /** A lesser problem, such as adware. It makes something suspicious, but never helps to make it malicious. */
  weak?: boolean;
  /** The page for this indicator on the source's own site. */
  link?: string;
  /** Other indicators this answer mentions. A connection is a lead, not a verdict. */
  related?: Related[];
  /** The number behind the status, for sources with a threshold. */
  score?: number;
  /** When the source last saw something bad. */
  seen?: number;
  /** What the team's rules made of this answer. Never stored. */
  aside?: string;
  /** Names of malware this answer ties it to. */
  malware?: string[];
  raw?: unknown;
}

export type KeyId = 'virustotal' | 'abuseipdb' | 'abusech' | 'greynoise' | 'crowdsec' | 'opentip' | 'metadefender' | 'pulsedive' | 'webrisk'
  | 'hybrid' | 'triage' | 'vulncheck' | 'chainabuse' | 'otx' | 'urlscan' | 'censys' | 'ipinfo' | 'hibp' | 'github' | 'nvd';

export interface Source {
  id: string;
  name: string;
  /** Sources without a key are always on. */
  key?: KeyId;
  /** Works without its key too, only slower. */
  optional?: boolean;
  /** The pace without a key. */
  perMinute?: number;
  types: IocType[];
  /** Lets a website ask it from the visitor's browser. The others need the Gnosis script or a server. */
  web?: boolean;
  /** Background sources describe an indicator and never judge it. */
  judges: boolean;
  /** Sources in one family count once when looking for independent agreement. */
  family?: string;
  /** How long an answer is reused before asking again. */
  freshHours: number;
  ask(ioc: Ioc, key: string, http: Http): Promise<Answer>;
}

export type Http = (url: string, init?: RequestInit) => Promise<Response>;

export type FailKind = 'busy' | 'limit' | 'key' | 'down';
export class SourceError extends Error {
  kind: FailKind;
  constructor(kind: FailKind, message: string) {
    super(message);
    this.kind = kind;
  }
}

export type Verdict =
  | 'Malicious' | 'Exploited' | 'Suspicious' | 'No detections' | 'Unknown' | 'No verdict' | 'Waiting';
