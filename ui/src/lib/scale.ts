/**
 * The UI scales with the screen: the root font size grows on large windows
 * (`html` in styles.css), and every size in the stylesheet is in `rem`, so the
 * whole page grows together. Sizes are still designed in pixels at the base
 * 16px; these helpers turn a design pixel into what the page needs.
 */

/** How much the page is scaled now (1 on a laptop, up to 1.5 on a large screen). */
export function uiScale(): number {
  const fs = parseFloat(getComputedStyle(document.documentElement).fontSize);
  return Number.isFinite(fs) && fs > 0 ? fs / 16 : 1;
}

/** A design-pixel size as a CSS length that scales with the page. */
export const rem = (px: number) => `${+(px / 16).toFixed(4)}rem`;

/** The window's width in design pixels, for layout decisions made in code. */
export const designWidth = () => window.innerWidth / uiScale();
