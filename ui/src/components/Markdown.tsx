import type { ReactNode } from 'react';
import { isHttp } from '../lib/format';
import { t } from '../lib/i18n';
import { highlightLines, langOf } from '../lib/highlight';
import { Link } from './Link';
import { FILE_IN_TEXT, FileRef, parseFileRef } from './FileRef';

// Model output and workspace files are rendered as React elements, never parsed
// as HTML, and nothing here loads a remote resource: images show their alt text.

const INLINE = new RegExp(
  [
    '(`[^`]+`)',                               // 1 code
    '(!\\[[^\\]]*\\]\\([^)\\s]+\\))',          // 2 image
    '(\\[[^\\]]+\\]\\([^)\\s]+\\))',           // 3 link
    '(\\*\\*[^*]+\\*\\*|__[^_]+__)',           // 4 bold
    '(~~[^~]+~~)',                             // 5 strike
    '((?<![\\w*])\\*[^*\\s][^*]*\\*(?![\\w*])|(?<![\\w_])_[^_\\s][^_]*_(?![\\w_]))', // 6 italic
    '(https?:\\/\\/[^\\s<>()]+[^\\s<>().,;:!?\'"])', // 7 bare link
    FILE_IN_TEXT,                              // 8 a file, maybe with :line
  ].join('|'),
  'g',
);

function inline(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  let k = 0;
  for (const m of text.matchAll(INLINE)) {
    if (m.index! > last) out.push(text.slice(last, m.index));
    const part = m[0];
    if (m[1]) {
      // A link written as code (`https://…`) is still a link.
      const code = part.slice(1, -1);
      const file = parseFileRef(code);
      out.push(/^https?:\/\/\S+$/.test(code) ? <Link key={k++} href={code}><code>{code}</code></Link>
        : file ? <FileRef key={k++} path={file.path} line={file.line}><code>{code}</code></FileRef>
        : <code key={k++}>{code}</code>);
    }
    else if (m[2]) {
      const alt = part.match(/^!\[([^\]]*)\]/)![1];
      out.push(<span key={k++} className="md-img">{alt ? t('findings.md.imageAlt', { alt }) : t('findings.md.image')}</span>);
    } else if (m[3]) {
      const [, label, href] = part.match(/^\[([^\]]+)\]\(([^)\s]+)\)$/)!;
      out.push(isHttp(href) ? <Link key={k++} href={href}>{inline(label)}</Link> : <span key={k++}>{inline(label)}</span>);
    } else if (m[4]) out.push(<strong key={k++}>{inline(part.slice(2, -2))}</strong>);
    else if (m[5]) out.push(<del key={k++}>{inline(part.slice(2, -2))}</del>);
    else if (m[6]) out.push(<em key={k++}>{inline(part.slice(1, -1))}</em>);
    else if (m[7]) out.push(<Link key={k++} href={part} />);
    else {
      const file = parseFileRef(part);
      out.push(file ? <FileRef key={k++} path={file.path} line={file.line}>{part}</FileRef> : part);
    }
    last = m.index! + part.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

const cells = (line: string) => line.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
const ITEM = /^\s*(?:([-*+])|(\d+)[.)])\s+(.*)$/;
const TASK = /^\[([ xX])\]\s+(.*)$/;

function listItem(text: string): ReactNode {
  const task = text.match(TASK);
  if (!task) return inline(text);
  const done = task[1] !== ' ';
  return <span className={'md-task' + (done ? ' done' : '')}><input type="checkbox" checked={done} readOnly disabled aria-label={done ? t('findings.md.done') : t('findings.md.notDone')} />{inline(task[2])}</span>;
}

const FENCE_ALIAS: Record<string, string> = {
  python: 'py', javascript: 'js', typescript: 'ts', shell: 'sh', console: 'sh', powershell: 'ps1',
  rust: 'rs', golang: 'go', kotlin: 'kt', csharp: 'cs', 'c++': 'cpp', yml: 'yaml',
};

function CodeBlock({ code, lang }: { code: string[]; lang: string }) {
  const painted = highlightLines(code, langOf('x.' + (FENCE_ALIAS[lang] ?? (lang || 'txt'))));
  return (
    <pre className="block" data-lang={lang || undefined}>
      {painted.map((node, i) => <span key={i}>{node}{i < painted.length - 1 ? '\n' : ''}</span>)}
    </pre>
  );
}

export function Markdown({ source }: { source: string }) {
  const lines = source.replace(/\r\n?/g, '\n').split('\n');
  const out: ReactNode[] = [];
  let para: string[] = [];
  let k = 0;
  const flush = () => {
    if (!para.length) return;
    if (para.length === 1) {
      out.push(<p key={k++}>{inline(para[0])}</p>);
    } else {
      const content: ReactNode[] = [];
      para.forEach((line, i) => {
        if (i > 0) content.push(<br key={k++} />);
        content.push(...inline(line));
      });
      out.push(<p key={k++}>{content}</p>);
    }
    para = [];
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const fence = line.match(/^\s*(```|~~~)\s*([\w+#.-]*)/);
    if (fence) {
      flush();
      const code: string[] = [];
      for (i++; i < lines.length && !lines[i].trim().startsWith(fence[1]); i++) code.push(lines[i]);
      out.push(<CodeBlock key={k++} code={code} lang={fence[2].toLowerCase()} />);
      continue;
    }
    const heading = line.match(/^(#{1,6})\s+(.*)$/);
    if (heading) {
      flush();
      const level = Math.min(heading[1].length, 4);
      const H = (`h${level}`) as 'h1' | 'h2' | 'h3' | 'h4';
      out.push(<H key={k++}>{inline(heading[2].replace(/\s*#+\s*$/, ''))}</H>);
      continue;
    }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) { flush(); out.push(<hr key={k++} />); continue; }
    const item = line.match(ITEM);
    if (item) {
      flush();
      const ordered = Boolean(item[2]);
      const start = ordered ? Number(item[2]) : 1;
      const items: ReactNode[][] = [];
      for (; i < lines.length; i++) {
        const next = lines[i].match(ITEM);
        if (!next || Boolean(next[2]) !== ordered) {
          if (lines[i].trim() && /^\s{2,}\S/.test(lines[i]) && items.length) {
            items[items.length - 1].push(' ', ...inline(lines[i].trim()));
            continue;
          }
          break;
        }
        items.push([listItem(next[3])]);
      }
      i--;
      const lis = items.map((nodes, n) => <li key={n}>{nodes}</li>);
      out.push(ordered ? <ol key={k++} start={start !== 1 ? start : undefined}>{lis}</ol> : <ul key={k++}>{lis}</ul>);
      continue;
    }
    if (/^\s*>/.test(line)) {
      flush();
      const text: string[] = [];
      for (; i < lines.length && /^\s*>/.test(lines[i]); i++) text.push(lines[i].replace(/^\s*>\s?/, ''));
      i--;
      out.push(<blockquote key={k++}><Markdown source={text.join('\n')} /></blockquote>);
      continue;
    }
    if (line.includes('|') && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1] ?? '')) {
      flush();
      const head = cells(line);
      const rows: string[][] = [];
      for (i += 2; i < lines.length && lines[i].includes('|') && lines[i].trim(); i++) rows.push(cells(lines[i]));
      i--;
      out.push(
        <div key={k++} className="md-table">
          <table>
            <thead><tr>{head.map((c, n) => <th key={n}>{inline(c)}</th>)}</tr></thead>
            <tbody>{rows.map((r, n) => <tr key={n}>{r.map((c, m) => <td key={m}>{inline(c)}</td>)}</tr>)}</tbody>
          </table>
        </div>,
      );
      continue;
    }
    if (!line.trim()) { flush(); continue; }
    para.push(line.trim());
  }
  flush();
  return <div className="md">{out}</div>;
}
