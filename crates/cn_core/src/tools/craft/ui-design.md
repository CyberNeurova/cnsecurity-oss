Building or changing a user interface: make it look designed, not generated.

1. Follow the project first. If it has a design system, tokens, a component library or an icon set, use those and nothing else.
2. No emoji anywhere: not in UI text, buttons, headings, empty states, logs, commit messages or READMEs. Use icons from one set: the project's, or Lucide (web), Material Symbols (Android/Flutter), SF Symbols (iOS). Icons are monochrome, one stroke width, sized to the text beside them.
3. Colour:
   - Neutrals do most of the work: a background, a surface, a border, two text greys.
   - One accent colour for the primary action and focus. Red only for errors and destructive actions, green only for success.
   - No rainbow gradients, neon glows, glassmorphism or drop shadows on everything. One gradient at most, and only if it means something.
   - Define colours once as tokens (CSS variables or theme), with a dark mode from the same tokens. Text must meet 4.5:1 contrast.
4. Layout and type:
   - One spacing scale (4 or 8 px steps) and stick to it. Align to a grid; generous whitespace beats boxes inside boxes.
   - One typeface (system UI or one well-known family), three or four sizes, two weights. Sentence case for labels and buttons.
   - Cards only for things the user acts on as a unit. Avoid nesting borders.
5. Words: short, plain, in the user's terms. Buttons say what they do ("Save changes", not "Submit"). No exclamation marks or marketing tone inside an app.
6. States: every view has loading, empty and error states, and a disabled state for actions that can't run yet. Errors say what happened and what to do.
7. Works everywhere: keyboard reachable with a visible focus ring, labels on every input, usable at 375 px wide and on a large screen.
8. Before you call it done, look at it: run it and take a screenshot (or open it in the browser) and fix what looks off: alignment, overflow, contrast, a stray default style.
