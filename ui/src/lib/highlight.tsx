import type { ReactNode } from 'react';

export type Lang = 'c' | 'hash' | 'sql' | 'plain';

const BY_EXT: Record<string, Lang> = {};
for (const e of 'c h cc cpp hpp cxx rs go js mjs cjs ts tsx jsx java kt swift cs php scala dart json css scss less proto'.split(' ')) BY_EXT[e] = 'c';
for (const e of 'py sh bash zsh rb yml yaml toml conf pl r ps1 mk env ini cfg dockerfile makefile'.split(' ')) BY_EXT[e] = 'hash';
for (const e of 'sql lua hs'.split(' ')) BY_EXT[e] = 'sql';

export function langOf(path: string | null | undefined): Lang {
  if (!path) return 'plain';
  const name = path.split('/').pop()!.toLowerCase();
  if (name === 'dockerfile' || name === 'makefile') return 'hash';
  const ext = name.includes('.') ? name.split('.').pop()! : '';
  return BY_EXT[ext] ?? 'plain';
}

const KEYWORDS = new Set(
  ('abstract as async await auto bool boolean break case catch char class const constexpr continue crate def default defer del ' +
   'delete do double dyn elif else enum except export extends extern false final finally float fn for from func function go goto ' +
   'if impl implements import in inline instanceof int interface is lambda let long loop match mod move mut namespace new nil none ' +
   'null not of or and override package pass private protected pub public raise ref return self Self short signed sizeof static ' +
   'struct super switch this throw throws trait true try type typedef typeof union unsigned unsafe use using var void volatile ' +
   'where while with yield None True False undefined uint8_t uint16_t uint32_t uint64_t int8_t int16_t int32_t int64_t size_t ' +
   'undefined1 undefined2 undefined4 undefined8 byte ulong uint ushort').split(' '),
);

const COMMENT: Record<Exclude<Lang, 'plain'>, string> = { c: '\\/\\/.*$', hash: '#.*$', sql: '--.*$' };
const cache = new Map<Lang, RegExp>();
function tokenizer(lang: Exclude<Lang, 'plain'>): RegExp {
  let rx = cache.get(lang);
  if (!rx) {
    rx = new RegExp(
      `(${COMMENT[lang]})|(${lang === 'c' ? '\\/\\*' : '(?!x)x'})` +
      `|("(?:[^"\\\\]|\\\\.)*"|'(?:[^'\\\\]|\\\\.)*')` +
      '|(\\b0x[0-9a-fA-F]+\\b|\\b\\d[\\d_]*(?:\\.\\d+)?\\b)' +
      '|([A-Za-z_]\\w*)(?=\\s*\\()|([A-Za-z_]\\w*)',
      'g',
    );
    cache.set(lang, rx);
  }
  return rx;
}

/** Token spans for each line. Block comments carry across lines. */
export function highlightLines(lines: string[], lang: Lang): ReactNode[] {
  if (lang === 'plain') return lines;
  const rx = tokenizer(lang);
  let inBlock = false;
  return lines.map((line, ln) => {
    const out: ReactNode[] = [];
    let k = 0;
    const span = (cls: string, text: string) => <span key={`${ln}-${k++}`} className={cls}>{text}</span>;
    let i = 0;
    if (inBlock) {
      const end = line.indexOf('*/');
      if (end < 0) return span('tk-com', line);
      out.push(span('tk-com', line.slice(0, end + 2)));
      i = end + 2;
      inBlock = false;
    }
    rx.lastIndex = i;
    let last = i;
    let m: RegExpExecArray | null;
    while ((m = rx.exec(line))) {
      if (m.index > last) out.push(line.slice(last, m.index));
      if (m[1] != null) { out.push(span('tk-com', m[1])); last = line.length; break; }
      if (m[2] != null) {
        const end = line.indexOf('*/', m.index + 2);
        if (end < 0) { out.push(span('tk-com', line.slice(m.index))); inBlock = true; last = line.length; break; }
        out.push(span('tk-com', line.slice(m.index, end + 2)));
        last = rx.lastIndex = end + 2;
        continue;
      }
      if (m[3] != null) out.push(span('tk-str', m[3]));
      else if (m[4] != null) out.push(span('tk-num', m[4]));
      else if (m[5] != null) out.push(span(KEYWORDS.has(m[5]) ? 'tk-kw' : 'tk-fn', m[5]));
      else if (m[6] != null) out.push(KEYWORDS.has(m[6]) ? span('tk-kw', m[6]) : m[6]);
      last = rx.lastIndex;
    }
    if (last < line.length) out.push(line.slice(last));
    return out;
  });
}
