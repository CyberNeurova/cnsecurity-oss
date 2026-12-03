Making a game.

1. Pick the engine from the target, unless the user named one:
   - Browser game, 2D: TypeScript with Phaser, or plain Canvas for something tiny. 3D in the browser: Three.js (Babylon.js for a fuller engine).
   - Desktop or console, 2D or 3D: Godot (GDScript) as the default; Unity (C#) if the user works in it; Bevy (Rust) only on request.
   - Python learning projects: Pygame.
   Ask during planning if the target (browser, desktop, mobile) isn't clear: it changes everything else.
2. Make it original: your own names, characters, art and levels. A game in a known genre is fine; a copy of a specific existing game is not.
3. Structure:
   - A main loop with a fixed timestep for the simulation and rendering separate from it, so speed doesn't depend on frame rate.
   - Scenes or states (boot, menu, play, pause, game over) with a clear switch between them.
   - Entities hold data; systems or scripts act on them. Keep input, physics, rendering, audio and UI in separate modules.
   - Tunable numbers (speed, gravity, spawn rates) in one config, not scattered through the code.
   - Assets under `assets/` by type; generate simple placeholder shapes or sounds rather than leaving gaps.
4. Build the smallest playable loop first (move, one goal, one way to lose), run it, then add to it. Each step stays playable.
5. Feel matters: input responds the same frame, a little easing and feedback (sound, flash, shake) on hits, and a restart that takes one key.
6. Menus and HUD follow the ui-design skill: no emoji, one icon set, restrained colours.
7. Test it: run it, play the core loop, and check pause, restart, losing and winning. Fix crashes and soft-locks before adding features.
