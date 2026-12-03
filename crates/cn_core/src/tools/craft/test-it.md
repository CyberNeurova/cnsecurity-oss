Testing something: proving it works, not assuming it.

1. Find how the project already tests (package scripts, a test folder, CI config) and use that runner. If there is none, add the standard one for the stack (Vitest/Jest, pytest, cargo test, go test) with one command to run it.
2. Decide what "works" means before writing tests: the user's goal, the inputs that matter, what must never happen. Write that down in one or two lines.
3. Test behaviour, not implementation: call the public function, endpoint or screen the way a user or caller would. One test per behaviour, named for what it proves.
4. Cover the cases that break things: empty, one, many; the boundaries; bad input; missing files or network; non-Latin text; a second run of the same thing.
5. Real over fake: run against a real local database, server or file where it's cheap. Mock only what you can't run here (a paid API, a device), and say what was mocked.
6. Run the tests and read the output. A test that never failed proves little: break the code briefly or check it fails without the fix.
7. For a UI or app, also drive it: start it, click through the main path, and look at the result (screenshot or page text).
8. Report plainly: what ran, how many passed, what failed with the actual error, and what wasn't tested and why. Never say "should work".
