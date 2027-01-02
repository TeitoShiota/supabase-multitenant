/**
 * One queue per key: tasks for the same key run one after the other in call order, tasks for
 * different keys do not wait for each other.
 *
 * A read-modify-write of a shared file (a project's `.env`) loses the other writer's change when two
 * calls overlap, because each reads the old content and the last rename wins. Pipelines run jobs in
 * parallel, so an overlap is the normal case. A failed task rejects its own caller only: the next
 * task in the queue still runs. The map holds a key only while work is queued for it.
 *
 * This serialises inside one panel process, which is how the panel runs. It does not coordinate
 * several processes sharing one data directory.
 */
const tails = new Map<string, Promise<unknown>>()

export function withKeyedLock<T>(key: string, task: () => Promise<T> | T): Promise<T> {
  const previous = tails.get(key) ?? Promise.resolve()
  const run = previous.then(task)
  const tail = run.then(
    () => undefined,
    () => undefined
  )
  tails.set(key, tail)
  void tail.then(() => {
    if (tails.get(key) === tail) tails.delete(key)
  })
  return run
}

/**
 * The one owner of a project's variables: its `.env` and its `project_env_vars` rows, keyed by the
 * project's slug (the name of the directory the `.env` lives in, which every writer knows). Every code
 * path that writes either runs its database write and its file write inside this, so two writers of
 * the same project cannot leave the file holding one value and the database another. It is not
 * re-entrant: a task that runs under it must not call another writer that takes it, or it waits for
 * itself.
 *
 * Lock order is always project owner, then the per-file queue of `mergeEnvFile`, never the reverse,
 * and nothing that holds the owner waits for a project's lifecycle slot (the lifecycle slot is taken
 * first by the saves that need it).
 */
export function withProjectEnvLock<T>(slug: string, task: () => Promise<T> | T): Promise<T> {
  return withKeyedLock(`project-env:${slug}`, task)
}

/**
 * Take the project's variable owner and keep it until the returned function is called. For a flow with
 * many early returns, where a callback would mean re-indenting it. The caller must release in a
 * `finally`.
 */
export async function holdProjectEnvLock(slug: string): Promise<() => void> {
  let release!: () => void
  const held = new Promise<void>((resolve) => {
    release = resolve
  })
  await new Promise<void>((entered) => {
    void withProjectEnvLock(slug, () => {
      entered()
      return held
    })
  })
  return release
}

/** How many keys currently have queued or running work (for tests). */
export function lockedKeyCount(): number {
  return tails.size
}
