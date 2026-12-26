/**
 * State that must exist once per process, however many copies of a module the bundler makes.
 *
 * Next.js compiles a module into every bundle that imports it: the instrumentation layer (the
 * backup scheduler) and each route get their own instance, with their own module-level variables.
 * A `Map` or a `let` in a module is therefore one per bundle, not one per process, and two bundles
 * that both think they own "what was already announced" announce it twice. State that has to be
 * shared lives here, on `globalThis` under a registered symbol (the way `db.ts` shares the Prisma
 * client).
 */

const registry = globalThis as unknown as Record<symbol, unknown>

/** The one state object for `name`, created on first use by whichever copy of the module asks first. */
export function processState<T extends object>(name: string, create: () => T): T {
  const key = Symbol.for(`smt.process-state.${name}`)
  const existing = registry[key] as T | undefined
  if (existing) return existing
  const fresh = create()
  registry[key] = fresh
  return fresh
}
