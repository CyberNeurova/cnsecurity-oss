Trying to break something on purpose (QA, hardening, a security pass on the user's own system).

1. Confirm it's the user's to test: their code, their app, their server or one they're authorised to test. Run destructive tries against a copy or a sandbox, never production data.
2. Map the surface first: inputs (forms, args, files, APIs, env), state (database, files, cache) and the boundaries between parts.
3. Attack each input with: empty, huge, wrong type, wrong encoding, non-Latin and emoji text, negative and zero numbers, duplicates, out-of-order calls, path tricks (`../`), injection strings for the sink it reaches (SQL, shell, HTML).
4. Attack the conditions: no network, slow network, a crash mid-write, two clients at once, a full disk, an expired login, a restart in the middle.
5. Watch for the real failures: crashes, hangs, data lost or corrupted, a wrong answer that looks right, an error that leaks internals, something allowed that shouldn't be.
6. Record each finding as: what you did, what happened, what should happen, and how bad it is. Keep a minimal reproduction.
7. Fix or propose fixes in order of severity, add a test for each one, and rerun the attack to show it's closed.
