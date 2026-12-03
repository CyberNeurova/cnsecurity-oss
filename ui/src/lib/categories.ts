import type { IconName } from '../components/Icon';
import { t } from './i18n';

export type Category = 'code' | 'binary' | 'network' | 'shell' | 'findings' | 'other';

export const CATEGORIES: Record<Category, { readonly name: string; icon: IconName }> = {
  code: { get name() { return t('projects.catCode'); }, icon: 'code' },
  binary: { get name() { return t('projects.catBinary'); }, icon: 'chip' },
  network: { get name() { return t('projects.catNetwork'); }, icon: 'globe' },
  shell: { get name() { return t('projects.catShell'); }, icon: 'terminal' },
  findings: { get name() { return t('projects.catFindings'); }, icon: 'flag' },
  other: { get name() { return t('projects.catOther'); }, icon: 'activity' },
};

const NAMES: Record<string, () => string> = {
  ShellExec: () => t('projects.toolShellExec'),
  FileRead: () => t('projects.toolFileRead'),
  FileWrite: () => t('projects.toolFileWrite'),
  FileEdit: () => t('projects.toolFileEdit'),
  Grep: () => t('projects.toolGrep'),
  Glob: () => t('projects.toolGlob'),
  ListDir: () => t('projects.toolListDir'),
  FindFolders: () => t('projects.toolFindFolders'),
  CodeMap: () => t('projects.toolCodeMap'),
  CodeRecon: () => t('projects.toolCodeRecon'),
  RunTests: () => t('projects.toolRunTests'),
  GhidraDecompile: () => t('projects.toolGhidraDecompile'),
  DecompileFunction: () => t('projects.toolDecompileFunction'),
  FunctionTable: () => t('projects.toolFunctionTable'),
  FindRefs: () => t('projects.toolFindRefs'),
  PatchBinary: () => t('projects.toolPatchBinary'),
  BinaryRecon: () => t('projects.toolBinaryRecon'),
  RuntimeMonitor: () => t('projects.toolRuntimeMonitor'),
  NetworkRecon: () => t('projects.toolNetworkRecon'),
  WebRecon: () => t('projects.toolWebRecon'),
  TlsRecon: () => t('projects.toolTlsRecon'),
  WebFetch: () => t('projects.toolWebFetch'),
  WebSearch: () => t('projects.toolWebSearch'),
  Browser: () => t('projects.toolBrowser'),
  FindingsWrite: () => t('projects.toolFindingsWrite'),
  FindingsRead: () => t('projects.toolFindingsRead'),
  EnsureTool: () => t('projects.toolEnsureTool'),
  SpawnAgents: () => t('projects.toolSpawnAgents'),
  TaskList: () => t('projects.toolTaskList'),
  Diagram: () => t('projects.toolDiagram'),
  Table: () => t('projects.toolTable'),
  Chart: () => t('projects.toolChart'),
  LoadTools: () => t('projects.toolLoadTools'),
};

export const toolName = (name: string) =>
  NAMES[name]?.() ?? (name || t('projects.step')).replace(/([a-z])([A-Z])/g, '$1 $2');

export function categoryOf(name: string): Category {
  const n = name.toLowerCase();
  if (n.startsWith('findings')) return 'findings';
  if (/^(fileread|filewrite|fileedit|grep|glob|listdir|findfolders|codemap|coderecon|runtests|applypatch)/.test(n)) return 'code';
  if (/ghidra|decompil|disasm|functiontable|findrefs|patchbinary|binary|runtimemonitor|frida|apk|adb/.test(n)) return 'binary';
  if (/networkrecon|webrecon|tlsrecon|webfetch|websearch|browser|http/.test(n)) return 'network';
  if (/shell|ensuretool|diagnose|devserver|background/.test(n)) return 'shell';
  return 'other';
}

// A shell command is filed by the program it runs, so a decompiler call shows
// under Binaries and an HTTP client under Network.
const NETWORK_CMD = /\b(nmap|masscan|curl|wget|httpx|subfinder|dnsx|nuclei|ffuf|gobuster|feroxbuster|nikto|dig|whois|katana|naabu|whatweb)\b|openssl\s+s_client/;
const BINARY_CMD = /\b(objdump|readelf|strings|r2|radare2|rizin|rz-(?:bin|asm|diff|find|sign|ax)|gdb|analyzeHeadless|xxd|hexdump|binwalk|apktool|jadx|frida|checksec|ldd)\b/;
const CODE_CMD = /\b(rg|grep|semgrep|bandit|gitleaks|trufflehog|trivy|pip-audit|osv-scanner|git)\b|npm\s+audit|cargo\s+audit/;

export function shellCategory(command: string): Category {
  if (NETWORK_CMD.test(command)) return 'network';
  if (BINARY_CMD.test(command)) return 'binary';
  if (CODE_CMD.test(command)) return 'code';
  return 'shell';
}

/** Extract a human-readable title from a raw shell command string.
 *  Strips leading variable assignments (UA="…"; FOO=bar;) and shows
 *  the first actual command, capped at 72 chars. */
export function shellTitle(cmd: string): string {
  // Strip one or more VAR="..."; / VAR='...'; / VAR=word; prefixes
  const stripped = cmd.replace(/^(?:[A-Z_][A-Z_0-9]*=(?:"(?:[^"\\]|\\.)*"|'[^']*'|\S+);\s*)+/i, '').trim();
  const s = stripped || cmd.trim();
  // Take only the first semicolon-separated segment (the first command)
  const first = s.split(';')[0].trim();
  return first.length > 72 ? first.slice(0, 71) + '…' : first;
}
