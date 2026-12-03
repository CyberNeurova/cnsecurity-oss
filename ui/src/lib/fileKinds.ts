// What a workspace file is, and how the viewer can show it.
import { t } from './i18n';

export type FileKind =
  | 'markdown' | 'image' | 'svg' | 'pdf' | 'har' | 'json' | 'jsonl' | 'csv' | 'html' | 'text' | 'binary';

/** The ways a kind can be shown; the first is the default. */
export type ViewMode = 'preview' | 'source' | 'requests' | 'formatted' | 'records' | 'table' | 'summary' | 'hex';

const IMAGE_TYPES: Record<string, string> = {
  png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp',
  bmp: 'image/bmp', ico: 'image/x-icon', avif: 'image/avif',
};

export function extOf(path: string): string {
  const name = path.split('/').pop()!.toLowerCase();
  return name.includes('.') ? name.split('.').pop()! : '';
}

/** The raster image type a file is shown as, or null. */
export function imageType(path: string): string | null {
  return IMAGE_TYPES[extOf(path)] ?? null;
}

export function kindOf(path: string, binary: boolean): FileKind {
  const ext = extOf(path);
  if (IMAGE_TYPES[ext]) return 'image';
  if (ext === 'pdf') return 'pdf';
  if (binary) return 'binary';
  if (ext === 'md' || ext === 'markdown' || ext === 'mdx') return 'markdown';
  if (ext === 'svg') return 'svg';
  if (ext === 'har') return 'har';
  if (ext === 'json' || ext === 'ipynb' || ext === 'map') return 'json';
  if (ext === 'jsonl' || ext === 'ndjson') return 'jsonl';
  if (ext === 'csv' || ext === 'tsv') return 'csv';
  if (ext === 'html' || ext === 'htm') return 'html';
  return 'text';
}

export const MODES: Record<FileKind, ViewMode[]> = {
  markdown: ['preview', 'source'],
  image: ['preview'],
  svg: ['preview', 'source'],
  pdf: ['preview'],
  har: ['requests', 'source'],
  json: ['formatted', 'source'],
  jsonl: ['records', 'source'],
  csv: ['table', 'source'],
  // A page saved from a target opens as source: preview is a choice.
  html: ['source', 'preview'],
  text: ['source'],
  binary: ['summary', 'hex'],
};

/** Labels are read when used, so they follow the language once it has loaded. */
export const MODE_LABEL: Record<ViewMode, string> = {
  get preview() { return t('session2.modePreview'); },
  get source() { return t('session2.modeSource'); },
  get requests() { return t('session2.modeRequests'); },
  get formatted() { return t('session2.modeFormatted'); },
  get records() { return t('session2.modeRecords'); },
  get table() { return t('session2.modeTable'); },
  get summary() { return t('session2.modeSummary'); },
  get hex() { return 'Hex'; },
};

const MAGIC: Array<[string, string]> = [
  ['7f454c46', 'session2.magicElf'],
  ['cafebabe', 'session2.magicJava'],
  ['feedface', 'session2.magicMacho'], ['feedfacf', 'session2.magicMacho'], ['cefaedfe', 'session2.magicMacho'], ['cffaedfe', 'session2.magicMacho'],
  ['4d5a', 'session2.magicPe'],
  ['504b0304', 'session2.magicZip'],
  ['1f8b', 'session2.magicGzip'],
  ['377abcaf271c', 'session2.magic7z'],
  ['526172211a07', 'session2.magicRar'],
  ['53514c69746520666f726d6174203300', 'session2.magicSqlite'],
  ['0061736d', 'session2.magicWasm'],
  ['d4c3b2a1', 'session2.magicPcap'], ['a1b2c3d4', 'session2.magicPcap'], ['0a0d0d0a', 'session2.magicPcapng'],
  ['6465780a', 'Android DEX'],
  ['25504446', 'session2.magicPdf'],
];

/** A plain name for a binary file, from its first bytes. */
export function describeBinary(headHex: string, path: string): string {
  const hex = headHex.toLowerCase();
  for (const [magic, name] of MAGIC) if (hex.startsWith(magic)) return name.startsWith('session2.') ? t(name as Parameters<typeof t>[0]) : name;
  const ext = extOf(path);
  return ext ? t('session2.binaryFileExt', { ext }) : t('session2.binaryFile');
}
