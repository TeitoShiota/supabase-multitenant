import { promises as fs } from 'node:fs'
import path from 'node:path'

import type { TenantGuard } from './external-db-apply'
import { getProjectsBasePath } from './paths'
import { ServiceGroupError, runUnlessDeleting } from './service-groups'

/**
 * The guard every external-endpoint registration runs under (#164): one tenant at a time, under
 * the project's own lifecycle lock, and only while the project still exists.
 *
 * Two windows are closed. (1) A delete owns the project: a relay created now would sit on the
 * network the delete is removing and pin it, so `runUnlessDeleting` refuses while a delete runs and
 * when one started or finished while this call queued. (2) A caller holding a project list taken
 * before a delete finished (the sync route reads the list first): the folder is gone, the project
 * is gone, and registering it would recreate a relay and a login for nothing. Both are reported for
 * that tenant and the rest carry on.
 */
export function projectLifecycleGuard(basePath: () => string = getProjectsBasePath): TenantGuard {
  return (slug, fn) => {
    const projectDir = path.join(basePath(), slug, 'docker')
    return runUnlessDeleting(projectDir, async () => {
      const present = await fs.stat(projectDir).then(
        (s) => s.isDirectory(),
        () => false
      )
      if (!present) throw new ServiceGroupError('the project no longer exists; nothing was registered')
      return fn()
    })
  }
}
