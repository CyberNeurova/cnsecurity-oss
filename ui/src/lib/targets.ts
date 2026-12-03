import type { Finding, ProjectSession } from '../api/types';

/** A scan target as the host it is about, or null when it isn't a site or
 * host (a codebase folder, a note): "https://shop.test/login" → "shop.test". */
export function hostOf(target: string | null | undefined): string | null {
  const t = (target ?? '').trim();
  if (!t || t === '.' || t === '..' || t.startsWith('/') || t.startsWith('./') || /\s/.test(t)) return null;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : 'https://' + t);
    const h = u.hostname.toLowerCase().replace(/^\*\./, '');
    return h.includes('.') || /^\d+\.\d+\.\d+\.\d+$/.test(h) || h === 'localhost' ? h : null;
  } catch {
    return null;
  }
}

/** Every scan of a host, across projects, newest first. */
export function scansOf(all: ProjectSession[], host: string): ProjectSession[] {
  return all.filter((s) => hostOf(s.target) === host).sort((a, b) => b.updated - a.updated);
}

/** Hosts that have been scanned, with how many scans and when last. */
export function testedHosts(all: ProjectSession[]): { host: string; scans: number; last: number }[] {
  const by = new Map<string, { host: string; scans: number; last: number }>();
  for (const s of all) {
    const h = hostOf(s.target);
    if (!h) continue;
    const e = by.get(h) ?? { host: h, scans: 0, last: 0 };
    e.scans += 1;
    e.last = Math.max(e.last, s.updated);
    by.set(h, e);
  }
  return [...by.values()].sort((a, b) => b.last - a.last);
}

/** One issue across scans, the server's way (`same_key` in findings_api.rs):
 * its category, title and host, as plain lower-case words. Works across
 * projects too, where `duplicate_of` (one project's) doesn't reach. */
export function issueOf(f: Finding): string {
  const words = (s: string | undefined) => (s ?? '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  let host = (f.target ?? '').toLowerCase();
  try { host = new URL(f.target ?? '').hostname.toLowerCase() || host; } catch { /* not a URL: as written */ }
  return `${words(f.category)}|${words(f.title)}|${host}`;
}

/** added: new in the later scan; open: in both; back: fixed before, found again;
 * fixed: marked fixed; notAgain: in the earlier scan only (not proof it's fixed). */
export type Compared = { added: Finding[]; open: Finding[]; back: Finding[]; fixed: Finding[]; notAgain: Finding[] };

/** How the later scan's findings stand against the earlier one's. */
export function compareFindings(earlier: Finding[], later: Finding[]): Compared {
  const before = new Map(earlier.map((f) => [issueOf(f), f]));
  const after = new Map(later.map((f) => [issueOf(f), f]));
  const gone = (f: Finding) => f.state === 'fixed' || f.state === 'verified';
  const out: Compared = { added: [], open: [], back: [], fixed: [], notAgain: [] };
  for (const [k, f] of after) {
    if (f.state === 'regressed') out.back.push(f);
    else if (gone(f)) out.fixed.push(f);
    else if (before.has(k)) out.open.push(f);
    else out.added.push(f);
  }
  for (const [k, f] of before) if (!after.has(k)) (gone(f) ? out.fixed : out.notAgain).push(f);
  return out;
}
