import { prisma } from './db'
import { storageEnvVars } from './storage-env'

/**
 * Mirror the storage values a `.env` repair wrote (or found) into the project's variable records.
 *
 * The env editor loads from the database, so a file-only repair would show a project without these
 * keys and the next edit would drop them (#163 follow-up). It runs inside `backfillStorageEnv`'s
 * per-project step, so the file and the records are one step. Only a missing or empty record is
 * filled, with the value the file holds. Returns how many records it wrote.
 */
export async function mirrorStorageEnv(slug: string, fileValues: Record<string, string>): Promise<number> {
  const row = await prisma.project.findUnique({
    where: { slug },
    select: {
      id: true,
      envVars: { where: { key: { in: Object.keys(storageEnvVars('')) } }, select: { key: true, value: true } },
    },
  })
  if (!row) return 0
  const have = new Map(row.envVars.map((v) => [v.key, v.value]))
  let mirrored = 0
  for (const [key, value] of Object.entries(fileValues)) {
    if (have.get(key) || !value) continue
    await prisma.projectEnvVar.upsert({
      where: { projectId_key: { projectId: row.id, key } },
      update: { value },
      create: { projectId: row.id, key, value },
    })
    mirrored++
  }
  return mirrored
}
