import { mkdirSync } from 'node:fs'
import path from 'node:path'

/**
 * Make a project exist on disk the way `createProject` leaves it (`projects/<slug>/docker`).
 * Deploys are refused for a project whose folder is gone (it was deleted), so tests that deploy
 * into a slug must create it first.
 */
export function makeProjectDir(dataDir: string, ...slugs: string[]): void {
  for (const slug of slugs) mkdirSync(path.join(dataDir, 'projects', slug, 'docker', 'volumes'), { recursive: true })
}
