Finding and fixing a bug.

1. Reproduce it first: the exact steps, input and output. If you can't reproduce it, gather evidence (logs, the error text, versions) before changing anything.
2. Read the actual error and stack trace; go to the line it names.
3. Narrow it down: the smallest input that still fails, then halve the code path (logs, a breakpoint, a quick test) until you find where good data turns bad.
4. Find the root cause, not the symptom. Ask why twice: why the value was wrong, and why nothing caught it.
5. Fix it at the cause with the smallest change that's right. Don't wrap it in a try/catch or a special case that hides it.
6. Add a test that fails before the fix and passes after.
7. Run the related tests and the original reproduction again.
8. Tell the user in two or three lines: what was wrong, why, what changed, and anything else that might be affected.
