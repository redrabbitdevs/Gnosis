import type { Answer, Ioc, IocType, KeyId, Verdict } from './types.ts';
import type { Policy } from './policy.ts';
import type { Tlp } from './tlp.ts';

/** What the local server sends to the screens. */
export interface KeySlot { last4: string; perDay: number; used: number }
/** Admins run the team, members look things up, viewers read what is shared with them. */
export type Role = 'Admin' | 'Member' | 'Viewer';
export interface Me { id: string; name: string; email: string; role: Role; password: boolean; sso: boolean }
export interface Person extends Me { used: number }
export interface Invite { id: string; email: string; role: Role; at: number; again: boolean }
export interface Activity { id: number; at: number; who: string; what: string }
export interface TeamSettings { cap: number; issuer: string; clientId: string; hasSecret: boolean; only: boolean }
export interface TeamView { people: Person[]; invites: Invite[]; settings: TeamSettings; activity: Activity[]; callback: string; secure: boolean }
/** Before anything else, the screens ask whether sign-in is needed. */
export interface SessionView { on: boolean; me: Me | null; sso: boolean; passwords: boolean }

export interface Config {
  keys: Record<KeyId, { shared: KeySlot | null; mine: KeySlot | null }>;
  hold: HoldEntry[]; /** The Pages version only: the address of the helper, or '' without one. */ helper?: string;
}
export interface HoldEntry { value: string; why: string; at: number }
export interface SourceReply {
  source: string;
  /** null while waiting. */
  answer: SentAnswer | null;
}
export type SentAnswer = (Omit<Answer, 'scanners' | 'raw' | 'strong' | 'weak' | 'related'> & { id: number; at: number; hasScanners: boolean; reused: boolean });
export interface Row extends Ioc {
  pos: number;
  verdict: Verdict;
  why: string;
  top: string;
  flagged: number;
  answered: number;
  replies: SourceReply[];
  team: TeamVerdict | null;
  care: Care[];
  savedIn: { id: string; name: string }[];
  /** How many other indicators the answers mention. */
  links: number;
  /** The lookup is empty when it belongs to someone else. */
  seen: { lookup: string; at: number; verdict: Verdict; by: string }[];
}
/** `held` means it is on the never look up list. */
export interface Link extends Ioc { how: string; by: string[]; verdict: Verdict | null; held: boolean }
export interface LinksView extends Ioc { tlp: Tlp | null; links: Link[] }
export type ConnectorKind = 'taxii-in' | 'taxii-out' | 'sentinel' | 'splunk' | 'elastic';
/** Its key is never sent back. `tlp` is the strictest label that may go there. */
export interface Connector { id: string; kind: ConnectorKind; name: string; place: string; tlp: Tlp; collection: string | null; into: string; last: number | null; note: string; failed: boolean }
export interface TokenRow { id: string; name: string; look: boolean; at: number; used: number | null; into: string; /** Whoever made it can no longer change the collection. */ stopped: boolean }
export interface ConnectView { connectors: Connector[]; tokens: TokenRow[] }
/** One tool a collection can be sent to. `there` is how many of its indicators the tool has now. */
export interface Outlet { id: string; name: string; kind: ConnectorKind; tlp: Tlp; allowed: boolean; auto: boolean; at: number | null; note: string; failed: boolean; there: number }
export interface RulesView { version: number; policy: Policy; /** Newest first. */ history: { version: number; at: number; by: string; why: string }[] }
/** How the rules compare with what people decided. `unknown` are those whose answers are no longer kept. */
export interface Agreement { decided: number; unknown: number; right: number; missed: number; alarms: number; sources: { id: string; right: number; missed: number; alarms: number }[]; differ: (Ioc & { verdict: Verdict; team: Decision; why: string; at: number; by: string })[] }
export interface Preview { looked: number; changed: number; examples: { value: string; was: Verdict; now: Verdict }[]; decided: number; before: number; after: number }
export type Health = 'Working' | 'Trouble' | 'Limit reached' | 'Key refused' | 'Not used yet' | 'Off';
/** The last 7 days. Times are in milliseconds, and `old` counts saved answers from more than 30 days ago. */
export interface HealthRow { id: string; name: string; state: Health; why: string; ok: number; failed: number; limit: number; reused: number; average: number; slowest: number; lastOk: number | null; used: number | null; perDay: number | null; old: number }
/** `held` ones are never looked up. */
export interface Node { key: string; type: IocType | 'Malware'; value: string; kind: 'saved' | 'found' | 'malware'; verdict: Verdict | null; held: boolean }
export interface Edge { from: string; to: string; how: string; by: string[] }
export interface GraphView { name: string; tlp: Tlp | null; /** Most connected first. */ nodes: Node[]; edges: Edge[]; /** Saved indicators that nothing connects. */ alone: number; /** Not sent because there are too many. */ left: number }
export interface LookupView { id: string; at: number; tlp: Tlp | null; now: number; waiting: number; total: number; rows: Row[] }
export interface HistoryRow { id: string; at: number; count: number; first: string; tally: Partial<Record<Verdict, number>>; hits: { value: string; verdict: Verdict }[] }

/** A match on a known-safe list. It is a caution and never changes the verdict. */
export interface Care { name: string; means: string; /** The part that matched, when it is not the whole value. */ match: string }
/** `at` is when it was copied: null if not yet, 0 if it is built in. */
export interface SafeList { id: string; name: string; means: string; on: boolean; at: number | null }
export const ROLES: Role[] = ['Admin', 'Member', 'Viewer'];
export interface Watch { days: number; until: number; alert: 'verdict' | 'count'; next: number; note: string }
export interface Alert extends Ioc { id: number; at: number; was: Verdict; now: Verdict; why: string; collection: string; name: string }
export interface AlertSettings { host: string; quiet: boolean }
export interface SafetyView { lists: SafeList[]; alerts: AlertSettings }

/** What people decided. It sits beside the sources' verdict and never replaces it. */
export type Decision = 'Confirmed malicious' | 'False positive';
export interface TeamVerdict { verdict: Decision; why: string; at: number; by: string }
/** Where a team verdict is set. Set in something with TLP:RED, it stays there. */
export type Where = { collection: string } | { lookup: string };

/** A copy of one verdict and everything behind it. Never edited, so an old verdict can always be explained. */
export interface VerdictRecord {
  id: number;
  at: number;
  kind: 'save' | 'check';
  /** Empty until there are accounts. */
  by: string;
  verdict: Verdict;
  why: string;
  rule: string;
  top: string;
  flagged: number;
  answered: number;
  replies: { source: string; answer: SentAnswer }[];
}
export interface SavedItem extends Ioc {
  id: string;
  at: number;
  note: string;
  tags: string[];
  team: TeamVerdict | null;
  care: Care[];
  /** Newest first. The last one is how it was when saved. */
  records: VerdictRecord[];
}
export type Access = 'owner' | 'edit' | 'view';
export interface Share { person: string; name: string; edit: boolean }
export interface CollectionView { access: Access; owner: string; everyone: { edit: boolean } | null; shares: Share[]; id: string; name: string; tlp: Tlp | null; at: number; now: number; checking: { lookup: string; waiting: number; total: number } | null; items: SavedItem[]; watch: Watch | null; /** Newest first. */ labels: LabelChange[]; file: CaseFile | null }
export type CaseStatus = 'Open' | 'In progress' | 'Closed';
export const STATUSES: CaseStatus[] = ['Open', 'In progress', 'Closed'];
export interface Task { id: string; text: string; /** Who it is for, or '' for nobody yet. */ person: string; name: string; done: number | null }
/** A step was noticed by Gnosis; an event was written by a person, and `about` is the indicator it concerns. */
export interface Event { id: string; at: number; by: string; kind: 'event' | 'step'; text: string; link: string; about: string }
export interface CaseFile { status: CaseStatus; lead: string; leadName: string; summary: string; opened: number; closed: number | null; tasks: Task[]; /** Newest first. */ timeline: Event[]; /** Who can be given a task. Empty when alone. */ people: { id: string; name: string }[] }
export interface LabelChange { at: number; by: string; was: Tlp | null; now: Tlp | null }
export interface CollectionRow { access: Access; owner: string; shared: string; id: string; name: string; tlp: Tlp | null; count: number; worst: Verdict | null; changed: number; last: number | null; every: number; hit: string; /** Open tasks count for the person asking, and one more for leading an open case. */ file: { status: CaseStatus; lead: string; mine: number } | null }
export interface SaveResult { saved: number; updated: number; waiting: number }
