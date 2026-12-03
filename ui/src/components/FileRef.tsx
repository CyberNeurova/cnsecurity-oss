import { createContext, useContext, type ReactNode } from 'react';
import { t } from '../lib/i18n';

/** Opens a file of the project in the code editor, at a line. A session provides it. */
export const OpenFile = createContext<((path: string, line: number | null) => void) | null>(null);

const EXT = 'py|js|jsx|ts|tsx|mjs|go|rs|java|kt|rb|php|c|h|cc|cpp|hpp|cs|swift|scala|sql|sh|yml|yaml|toml|json|html|css|vue|svelte|tf|ini|conf|env|lock|xml|gradle|md';
/** "src/app.py:42", "users.py", "./a/b.ts:3:7" */
export const FILE_REF = new RegExp(`^(?:\\.\\/)?((?:[\\w.-]+\\/)*[\\w.-]+\\.(?:${EXT}))(?::(\\d+))?(?::\\d+)?$`);
/** The same, found inside running text. */
export const FILE_IN_TEXT = `(?<![\\w/.:-])((?:\\.\\/)?(?:[\\w.-]+\\/)*[\\w-]+\\.(?:${EXT})(?::\\d+)?)(?![\\w/])`;

export function parseFileRef(text: string): { path: string; line: number | null } | null {
  const m = FILE_REF.exec(text.trim());
  return m ? { path: m[1], line: m[2] ? Number(m[2]) : null } : null;
}

/** A file mention that opens the editor at its line, where a session can; plain text elsewhere. */
export function FileRef({ path, line, children }: { path: string; line: number | null; children: ReactNode }) {
  const open = useContext(OpenFile);
  if (!open) return <>{children}</>;
  return (
    <button type="button" className="file-ref" title={t('files.openAt', { path, line: line ?? 1 })}
            onClick={(e) => { e.preventDefault(); e.stopPropagation(); open(path, line); }}>
      {children}
    </button>
  );
}
