Choosing the language, framework, database and layout of a new project.

1. What the user said wins. If they named a language, framework, database or host, use it, and don't argue it again.
2. Otherwise decide from the job, not habit:
   - Web app with a UI: TypeScript. React + Vite for an app behind a login; Next.js when pages must be indexable or server-rendered. Tailwind or plain CSS modules, not both.
   - API or service: TypeScript (Fastify/Hono) or Python (FastAPI) for most; Go for small fast network services; Rust only when the user wants it or memory/latency really matter.
   - CLI tool: Go or Rust for a single binary to ship; Python for a script the user runs themselves.
   - Data, ML, automation: Python.
   - Mobile: Flutter or React Native for both platforms; Swift/Kotlin when the user wants native.
   - Desktop: Tauri (Rust + web UI); Electron only if the project already uses it.
   - Game: see the game-dev skill.
3. Database:
   - SQLite for a single-user app, a prototype or anything local; Postgres once there are several users, a server or relational data; Redis only as a cache or queue beside one of those.
   - A document store (MongoDB) only when the data really has no fixed shape.
   - Use an ORM or query builder the stack already knows (Prisma/Drizzle, SQLAlchemy, sqlx), with migrations from day one.
4. Ask during planning, once, when a choice is costly to change later and the user hasn't said: the database, a hosted service that costs money, a framework they'd have to learn, auth. Put your recommendation first with one line of why, and offer one alternative. Don't ask about choices that are cheap to change (a lint rule, a folder name).
5. Clean architecture, sized to the project:
   - Split by feature or domain (`users/`, `billing/`), not by file type, once there are more than a handful of files.
   - Keep the core logic free of the framework and the database: handlers call services, services call a repository. Small scripts don't need these layers.
   - One entry point; config from environment variables with a checked-in `.env.example`; no secrets in the repo.
   - A README with how to install, run and test, in that order.
6. Say the choices in the plan in one short block (stack, database, layout, how it runs) before you scaffold, so the user can redirect early.
