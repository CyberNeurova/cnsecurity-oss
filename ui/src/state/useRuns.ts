import { useEffect, useReducer, useRef } from 'react';
import { api } from '../api/client';
import type { Turn } from '../api/types';
import { MissionStore } from './mission';

interface Entry {
  store: MissionStore;
  live: boolean;
  close: () => void;
}

/** Follow a running turn: its stream replays the run from the start, then stays live. */
function follow(store: MissionStore, run: string): () => void {
  let source: EventSource | null = null;
  let retry = 0;
  let closed = false;
  const open = () => {
    const es = new EventSource(api.streamUrl(run));
    source = es;
    es.onmessage = (m) => {
      try { store.apply(JSON.parse(m.data)); } catch { /* malformed line */ }
      if (store.state.outcome) es.close();
    };
    es.onerror = () => {
      es.close();
      if (closed || store.state.outcome) return;
      retry = window.setTimeout(() => { store.reset(); open(); }, 2000);
    };
  };
  open();
  return () => { closed = true; source?.close(); window.clearTimeout(retry); };
}

/** Replay a finished turn from its saved events. */
function replay(store: MissionStore, project: string, turn: Turn): () => void {
  let cancelled = false;
  api.runEvents(project, turn.run).then(
    (events) => {
      if (cancelled) return;
      for (const e of events) store.apply(e);
      if (!store.state.outcome) store.finish(turn.status === 'interrupted' ? 'interrupted' : turn.status === 'done' ? 'done' : 'failed');
    },
    () => { if (!cancelled) store.finish(turn.status === 'interrupted' ? 'interrupted' : 'failed'); },
  );
  return () => { cancelled = true; };
}

/** One store per turn of a session: live for the running one, replayed for the rest. */
export function useRuns(project: string, turns: Turn[]) {
  const entries = useRef(new Map<string, Entry>());
  const [, bump] = useReducer((n: number) => n + 1, 0);

  useEffect(() => {
    let added = false;
    for (const turn of turns) {
      const existing = entries.current.get(turn.run);
      const running = turn.status === 'running';
      // A run the page followed live but whose stream ended early: read it back from disk.
      if (existing && (existing.live === running || existing.store.state.outcome)) continue;
      existing?.close();
      const store = new MissionStore();
      const unsubscribe = store.subscribe(bump);
      const stop = running ? follow(store, turn.run) : replay(store, project, turn);
      entries.current.set(turn.run, {
        store, live: running, close: () => { stop(); unsubscribe(); store.dispose(); },
      });
      added = true;
    }
    if (added) bump();
  }, [project, turns]);

  useEffect(() => {
    const map = entries.current;
    return () => {
      for (const e of map.values()) e.close();
      map.clear();
    };
  }, [project]);

  return (run: string): MissionStore | undefined => entries.current.get(run)?.store;
}
