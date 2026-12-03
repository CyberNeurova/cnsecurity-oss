import { useEffect, useState } from 'react';

/** Classes `more-start` / `more-end` while a horizontal strip has hidden content on that side.
 *  Returns a callback ref, so it also works for an element that appears after the first render. */
export function useScrollEdges<T extends HTMLElement>() {
  const [el, setEl] = useState<T | null>(null);
  const [edges, setEdges] = useState('');

  useEffect(() => {
    if (!el) { setEdges(''); return; }
    const update = () => {
      const start = el.scrollLeft > 2;
      const end = el.scrollLeft + el.clientWidth < el.scrollWidth - 2;
      setEdges((start ? ' more-start' : '') + (end ? ' more-end' : ''));
    };
    update();
    el.addEventListener('scroll', update, { passive: true });
    const resize = new ResizeObserver(update);
    resize.observe(el);
    const children = new MutationObserver(update);
    children.observe(el, { childList: true, subtree: true, characterData: true });
    return () => {
      el.removeEventListener('scroll', update);
      resize.disconnect();
      children.disconnect();
    };
  }, [el]);

  return [setEl, edges] as const;
}
