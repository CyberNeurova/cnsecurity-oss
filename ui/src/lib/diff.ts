export type DiffRow =
  | { op: ' ' | '+' | '-'; text: string; a: number | null; b: number | null }
  | { op: 'gap'; hidden: number };

/** Line diff of `before` → `after`, unchanged runs folded to `context` lines. */
export function diffLines(before: string, after: string, context = 3): DiffRow[] {
  const a = before ? before.split('\n') : [];
  const b = after ? after.split('\n') : [];
  let p = 0;
  while (p < a.length && p < b.length && a[p] === b[p]) p++;
  let s = 0;
  while (s < a.length - p && s < b.length - p && a[a.length - 1 - s] === b[b.length - 1 - s]) s++;
  const A = a.slice(p, a.length - s);
  const B = b.slice(p, b.length - s);

  const ops: Array<' ' | '+' | '-'> = [];
  if (A.length * B.length <= 1_500_000) {
    // LCS table from the end, then walk forward.
    const w = B.length + 1;
    const t = new Uint32Array((A.length + 1) * w);
    for (let i = A.length - 1; i >= 0; i--) {
      for (let j = B.length - 1; j >= 0; j--) {
        t[i * w + j] = A[i] === B[j] ? t[(i + 1) * w + j + 1] + 1 : Math.max(t[(i + 1) * w + j], t[i * w + j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < A.length || j < B.length) {
      if (i < A.length && j < B.length && A[i] === B[j]) { ops.push(' '); i++; j++; }
      else if (j >= B.length || (i < A.length && t[(i + 1) * w + j] >= t[i * w + j + 1])) { ops.push('-'); i++; }
      else { ops.push('+'); j++; }
    }
  } else {
    for (let i = 0; i < A.length; i++) ops.push('-');
    for (let j = 0; j < B.length; j++) ops.push('+');
  }

  const full: DiffRow[] = [];
  let ai = 0;
  let bi = 0;
  const same = (n: number) => {
    for (let k = 0; k < n; k++) { full.push({ op: ' ', text: a[ai], a: ai + 1, b: bi + 1 }); ai++; bi++; }
  };
  same(p);
  for (const op of ops) {
    if (op === ' ') same(1);
    else if (op === '-') { full.push({ op, text: a[ai], a: ai + 1, b: null }); ai++; }
    else { full.push({ op, text: b[bi], a: null, b: bi + 1 }); bi++; }
  }
  same(s);

  // Fold unchanged runs longer than two contexts.
  const out: DiffRow[] = [];
  let run: DiffRow[] = [];
  const flush = (atStart: boolean, atEnd: boolean) => {
    const head = atStart ? 0 : context;
    const tail = atEnd ? 0 : context;
    if (run.length > head + tail + 1) {
      out.push(...run.slice(0, head), { op: 'gap', hidden: run.length - head - tail }, ...run.slice(run.length - tail));
    } else out.push(...run);
    run = [];
  };
  let started = false;
  for (const row of full) {
    if (row.op === ' ') { run.push(row); continue; }
    flush(!started, false);
    started = true;
    out.push(row);
  }
  flush(!started, true);
  return out;
}
