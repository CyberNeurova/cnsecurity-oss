import type { Action } from '../state/mission';
import { locale, t } from './i18n';
import type { Dict } from '../i18n/en';

const say = (one: keyof Dict, other: keyof Dict) => (n: number) => (n === 1 ? t(one) : t(other, { n }));

// A run of steps said in one line: "Ran 3 commands, read 2 files and fetched a page".

const VERBS: Array<[RegExp, (n: number) => string]> = [
  [/^ShellExec$/, say('steps.cmdOne', 'steps.cmdOther')],
  [/^(FileRead)$/, say('steps.readOne', 'steps.readOther')],
  [/^(FileWrite|FileEdit|PatchBinary)$/, say('steps.changeOne', 'steps.changeOther')],
  [/^(Grep|Glob|ListDir|FindFolders|CodeMap|CodeRecon)$/, say('steps.searchFilesOne', 'steps.searchFilesOther')],
  [/^WebFetch$/, say('steps.fetchOne', 'steps.fetchOther')],
  [/^WebSearch$/, say('steps.webOne', 'steps.webOther')],
  [/^Browser$/, say('steps.browserOne', 'steps.browserOther')],
  [/^FindingsWrite$/, say('steps.findingOne', 'steps.findingOther')],
  [/^FindingsRead$/, () => t('steps.readFindings')],
  [/Recon$|^RuntimeMonitor$/, say('steps.surveyOne', 'steps.surveyOther')],
  [/^(GhidraDecompile|DecompileFunction|FunctionTable|FindRefs)$/, say('steps.reOne', 'steps.reOther')],
  [/^SpawnAgents$/, say('steps.helpersOne', 'steps.helpersOther')],
];

function join(parts: string[]): string {
  if (parts.length <= 1) return parts[0] ?? '';
  try { return new Intl.ListFormat(locale(), { type: 'conjunction' }).format(parts); } catch { return parts.join(', '); }
}

export function summarizeSteps(actions: Action[]): string {
  const counts = new Map<number, number>();
  let other = 0;
  for (const a of actions) {
    const i = VERBS.findIndex(([re]) => re.test(a.name));
    if (i < 0) other++;
    else counts.set(i, (counts.get(i) ?? 0) + 1);
  }
  const parts = [...counts.entries()].sort((x, y) => x[0] - y[0]).map(([i, n]) => VERBS[i][1](n));
  if (other) parts.push(other === 1 ? t('steps.toolOne') : t('steps.toolOther', { n: other }));
  const text = join(parts);
  return text.charAt(0).toLocaleUpperCase(locale()) + text.slice(1);
}
