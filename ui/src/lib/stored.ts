import { useEffect, useRef, useState, type Dispatch, type SetStateAction } from 'react';

/**
 * State kept in this browser under `key`, so what a person typed or attached
 * survives a page switch or a reload until they send it or remove it. An
 * empty value (`isEmpty`) removes the stored copy. Storage can be off (a
 * private window): the state then lasts as long as the page.
 */
export function useStoredState<T>(key: string, initial: T, isEmpty: (v: T) => boolean): [T, Dispatch<SetStateAction<T>>] {
  const [value, setValue] = useState<T>(() => {
    try {
      const raw = localStorage.getItem(key);
      return raw == null ? initial : (JSON.parse(raw) as T);
    } catch {
      return initial;
    }
  });
  // Another place's key (the same component showing another session): its own copy.
  const shown = useRef(key);
  useEffect(() => {
    if (shown.current === key) return;
    shown.current = key;
    try {
      const raw = localStorage.getItem(key);
      setValue(raw == null ? initial : (JSON.parse(raw) as T));
    } catch {
      setValue(initial);
    }
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    try {
      if (isEmpty(value)) localStorage.removeItem(key);
      else localStorage.setItem(key, JSON.stringify(value));
    } catch { /* storage off: kept for this visit */ }
  }, [key, value]); // eslint-disable-line react-hooks/exhaustive-deps
  return [value, setValue];
}
