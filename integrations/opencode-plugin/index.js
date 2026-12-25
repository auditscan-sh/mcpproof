/**
 * Thin OpenCode V2 adapter for the MCPProof runtime guard.
 *
 * The pure policy lives in `lib.js`; this entrypoint only registers the three
 * hooks on the OpenCode plugin context. `@opencode/plugin` is imported here
 * (and nowhere else) so `lib.js` and its tests run offline without install.
 *
 * API assumptions verified against the OpenCode V2 server plugin docs and the
 * published `@opencode/plugin` 2.6.7 type declarations:
 *   - default export is created with `Plugin.define({ id, setup(ctx) })`
 *   - `setup(ctx)` receives `ctx.options`, `ctx.location.directory`, and hook
 *     domains; each `hook(name, callback)` call resolves to a `Registration`
 *   - hook callbacks receive one owned, mutable event object
 *   - `tool.execute.before`: `{ tool, input }`; throwing blocks the call
 *   - `tool.execute.after`: `{ tool, status: "completed", result }` or
 *     `{ tool, status: "error", error }`; `result` is
 *     `{ content?, output?, metadata? }`
 *   - `shell.create.before`: `{ command, cwd, timeout, shell, env }`
 *
 * @module opencode-mcpproof-guard
 */

import { Plugin } from "@opencode/plugin"
import { createGuard } from "./lib.js"

export { createGuard } from "./lib.js"

export default Plugin.define({
  id: "mcpproof.guard",
  async setup(ctx) {
    const guard = createGuard(ctx.options ?? {}, {
      directory: ctx.location?.directory,
    })

    const registrations = []
    const register = async (name, callback) => {
      const registration = await ctx.tool.hook(name, callback)
      if (registration) registrations.push(registration)
    }

    await register("execute.before", (event) => guard.toolExecuteBefore(event))
    await register("execute.after", (event) => guard.toolExecuteAfter(event))

    const shellRegistration = await ctx.shell.hook("create.before", (event) =>
      guard.shellCreateBefore(event),
    )
    if (shellRegistration) registrations.push(shellRegistration)

    return async () => {
      for (const registration of registrations.reverse()) {
        try {
          await registration.dispose?.()
        } catch {
          // Cleanup is best effort; OpenCode also disposes on unload.
        }
      }
    }
  },
})
