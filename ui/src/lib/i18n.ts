// Languages, CyberNeurova's way: English by default (so the browser can offer
// its own translation of everything), a bundled language when the person picks
// one, and a one-time suggestion from the country Cloudflare sees.
import en, { type Dict } from '../i18n/en';

export const LANGUAGES: { code: string; name: string }[] = [
  { code: 'en', name: 'English' },
  { code: 'ar', name: 'العربية' },
  { code: 'zh', name: '中文' },
  { code: 'es', name: 'Español' },
  { code: 'fa', name: 'فارسی' },
  { code: 'fr', name: 'Français' },
  { code: 'de', name: 'Deutsch' },
  { code: 'hi', name: 'हिन्दी' },
  { code: 'ja', name: '日本語' },
  { code: 'ko', name: '한국어' },
  { code: 'nl', name: 'Nederlands' },
  { code: 'pt', name: 'Português' },
  { code: 'ru', name: 'Русский' },
  { code: 'tr', name: 'Türkçe' },
  { code: 'vi', name: 'Tiếng Việt' },
  { code: 'id', name: 'Bahasa Indonesia' },
];
const RTL = new Set(['ar', 'fa']);

/** Country (ISO alpha-2) → the bundled language most people there read. */
const COUNTRY_LANG: Record<string, string> = {
  FR: 'fr', BE: 'fr', LU: 'fr', MC: 'fr', SN: 'fr', CI: 'fr', CM: 'fr', ML: 'fr', BF: 'fr', NE: 'fr', TG: 'fr', BJ: 'fr', GA: 'fr', CG: 'fr', CD: 'fr', MG: 'fr', HT: 'fr',
  DE: 'de', AT: 'de', CH: 'de', LI: 'de',
  ES: 'es', MX: 'es', AR: 'es', CO: 'es', CL: 'es', PE: 'es', VE: 'es', EC: 'es', GT: 'es', CU: 'es', BO: 'es', DO: 'es', HN: 'es', PY: 'es', SV: 'es', NI: 'es', CR: 'es', PA: 'es', UY: 'es',
  BR: 'pt', PT: 'pt', AO: 'pt', MZ: 'pt', CV: 'pt',
  RU: 'ru', BY: 'ru', KZ: 'ru', KG: 'ru',
  CN: 'zh', TW: 'zh', HK: 'zh', MO: 'zh',
  JP: 'ja', KR: 'ko', NL: 'nl', TR: 'tr', VN: 'vi', ID: 'id',
  IR: 'fa', AF: 'fa',
  SA: 'ar', AE: 'ar', EG: 'ar', MA: 'ar', DZ: 'ar', TN: 'ar', LY: 'ar', IQ: 'ar', JO: 'ar', KW: 'ar', QA: 'ar', OM: 'ar', BH: 'ar', LB: 'ar', SY: 'ar', YE: 'ar', SD: 'ar', PS: 'ar',
};

const KEY = 'cn.locale';
const SUGGESTED = 'cn.localeSuggested';
const store = {
  get: (k: string) => { try { return localStorage.getItem(k); } catch { return null; } },
  set: (k: string, v: string) => { try { localStorage.setItem(k, v); } catch { /* private mode */ } },
};

let current = 'en';
let dict: Dict = en;

export const locale = () => current;

/** Load the saved language before the first render. */
let detected = false;

/** The first of the browser's languages that we have, by its main part ("pt-BR" → "pt"). */
export function browserLanguage(): string | null {
  const list = (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language]).filter(Boolean);
  for (const tag of list) {
    const code = tag.toLowerCase().split('-')[0];
    if (LANGUAGES.some((l) => l.code === code)) return code;
  }
  return null;
}

export async function initI18n() {
  let want = store.get(KEY);
  // No choice yet: use the browser's language when we have it.
  if (!want) {
    const b = browserLanguage();
    if (b && b !== 'en') { want = b; detected = true; }
  }
  if (want && want !== 'en' && LANGUAGES.some((l) => l.code === want)) {
    try {
      const mod = await import(`../i18n/${want}.ts`);
      dict = { ...en, ...(mod.default as Partial<Dict>) };
      current = want;
    } catch { detected = false; /* fall back to English */ }
  }
  document.documentElement.lang = current;
  document.documentElement.dir = RTL.has(current) ? 'rtl' : 'ltr';
}

/** A translated string; `{name}` placeholders filled from `vars`. */
export function t(key: keyof Dict, vars?: Record<string, string | number>): string {
  let s = dict[key] ?? en[key] ?? String(key);
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.split(`{${k}}`).join(String(v));
  return s;
}

/** Switch language: saved here and to the account, then a reload applies it everywhere. */
export async function setLocale(code: string, save?: (code: string) => Promise<unknown>) {
  store.set(KEY, code);
  store.set(SUGGESTED, '1');
  try { await save?.(code); } catch { /* the local choice still applies */ }
  window.location.reload();
}

/** The language was picked from the browser (no choice saved yet): say so, once. */
export function detectedLanguage(): { code: string; name: string } | null {
  if (!detected || store.get(SUGGESTED)) return null;
  return LANGUAGES.find((l) => l.code === current) ?? null;
}

/** Keep the detected language as the person's choice. */
export function keepDetected() {
  store.set(KEY, current);
  store.set(SUGGESTED, '1');
  detected = false;
}

/** Whether this browser has a saved language choice. */
export const hasChoice = () => !!store.get(KEY);

/** The language to suggest for a country, once, when none was chosen and the
 *  browser's own language isn't one we have (an English browser stays English). */
export function suggestion(country: string | null | undefined): { code: string; name: string } | null {
  if (!country || store.get(KEY) || store.get(SUGGESTED) || detected || browserLanguage()) return null;
  const code = COUNTRY_LANG[country.toUpperCase()];
  if (!code || code === 'en') return null;
  return LANGUAGES.find((l) => l.code === code) ?? null;
}

export const dismissSuggestion = () => store.set(SUGGESTED, '1');

/** A country's name in the current language. */
export function countryName(code: string): string {
  try { return new Intl.DisplayNames([current], { type: 'region' }).of(code) ?? code; } catch { return code; }
}
