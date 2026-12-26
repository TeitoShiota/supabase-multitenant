import { NextRequest, NextResponse } from 'next/server'
import { requireProjectPermission } from '@/lib/access'
import {
  BACKUP_KINDS,
  BackupNotReadyError,
  InvalidBackupOptionsError,
  DEFAULT_RETENTION,
  createDatabaseBackup,
  createStorageBackup,
  listBackups,
  pruneBackups,
  backupFootprint,
  type BackupKind,
} from '@/lib/backup'
import { loadBackupSummaries } from '@/lib/backup-health'

interface RouteContext {
  params: Promise<{ id: string }>
}

export async function GET(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  try {
    const access = await requireProjectPermission(request, id, 'backup:read')
    if (access.response) return access.response

    const [backups, footprint, summaries] = await Promise.all([
      listBackups(id),
      backupFootprint(id),
      loadBackupSummaries([access.project.id]),
    ])

    return NextResponse.json({
      backups,
      footprintBytes: footprint,
      status: summaries.get(access.project.id) ?? null,
    })
  } catch (error) {
    console.error('List backups error:', error)
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
  }
}

export async function POST(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  try {
    const access = await requireProjectPermission(request, id, 'backup:create')
    if (access.response) return access.response

    const body = await request.json().catch(() => ({}))
    const kind: BackupKind = body?.kind ?? 'database'

    if (!BACKUP_KINDS.includes(kind)) {
      return NextResponse.json(
        { error: `kind must be one of: ${BACKUP_KINDS.join(', ')}` },
        { status: 400 }
      )
    }

    const project = { id: access.project.id, slug: access.project.slug }

    let created
    try {
      created =
        kind === 'database'
          ? await createDatabaseBackup(project, { schemas: body?.schemas, scope: body?.scope })
          : await createStorageBackup(project)
    } catch (error) {
      // "The project is not running yet" is an instruction, not a server fault.
      if (error instanceof InvalidBackupOptionsError) {
        return NextResponse.json({ error: error.message }, { status: error.status })
      }
      if (error instanceof BackupNotReadyError) {
        return NextResponse.json({ error: error.message }, { status: error.status })
      }
      throw error
    }

    // Apply retention immediately so a schedule can't grow without bound.
    const pruned = await pruneBackups(id, DEFAULT_RETENTION)

    return NextResponse.json({
      backup: created,
      pruned: pruned.length,
      retention: DEFAULT_RETENTION,
    })
  } catch (error) {
    console.error('Create backup error:', error)
    const message = error instanceof Error ? error.message : 'Backup failed'
    return NextResponse.json({ error: message }, { status: 500 })
  }
}
