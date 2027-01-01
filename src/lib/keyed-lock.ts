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

/** How many keys currently have queued or running work (for tests). */
export function lockedKeyCount(): number {
  return tails.size
}
