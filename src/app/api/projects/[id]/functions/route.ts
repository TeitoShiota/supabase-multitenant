import { NextRequest, NextResponse } from 'next/server'

import { recordAudit } from '@/lib/access'
import { requireProjectAccess, viaToken } from '@/lib/project-tokens'
import {
  EdgeFunctionError,
  deployFunction,
  deployFunctionArchive,
  deploySharedArchive,
  listFunctions,
  restartFunctionsRuntime,
  sharedInfo,
  uploadLimits,
} from '@/lib/edge-functions'
import { BodyError, readLimitedBody } from '@/lib/request-body'
import { archiveByteCap } from '@/lib/tar-archive'

interface RouteContext {
  params: Promise<{ id: string }>
}

function failure(error: unknown) {
  if (error instanceof EdgeFunctionError || error instanceof BodyError) {
    return NextResponse.json({ error: error.message }, { status: error.status })
  }
  console.error('Edge functions error:', error)
  return NextResponse.json({ error: 'Internal server error' }, { status: 500 })
}

/** GET: the project's deployed edge functions and its `_shared` folder (#149, ADR-0004). */
export async function GET(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  const auth = await requireProjectAccess(request, id, 'project:read')
  if ('response' in auth && auth.response) return auth.response
  try {
    const [functions, shared] = await Promise.all([listFunctions(auth.project.slug), sharedInfo(auth.project.slug)])
    return NextResponse.json({ functions, shared, maxUploadBytes: uploadLimits().maxBytes })
  } catch (error) {
    return failure(error)
  }
}

/** Body types that mean "this is a .tar.gz". Anything else keeps the original JSON behaviour. */
const ARCHIVE_TYPES = new Set(['application/gzip', 'application/x-gzip', 'application/x-tar+gzip', 'application/octet-stream'])

type Upload = { kind: 'function'; name: string } | { kind: 'shared'; replace: boolean }

/** Largest JSON body: a 512 KiB `index.ts` of control characters escapes to ~3 MiB, plus the name. */
const JSON_BODY_CAP = 4 * 1024 * 1024

/**
 * `?name=<fn>` deploys a function folder, `?shared=1` the project's `_shared` folder (`&replace=1`
 * to empty it first). Anything else is refused: a repeated or unknown parameter is a typo that
 * should not silently deploy something other than what was meant.
 */
function parseUpload(url: URL): Upload | EdgeFunctionError {
  const params = url.searchParams
  for (const key of new Set(params.keys())) {
    if (!['name', 'shared', 'replace'].includes(key)) return new EdgeFunctionError(`Unknown query parameter "${key}"`)
    if (params.getAll(key).length > 1) return new EdgeFunctionError(`Query parameter "${key}" was given more than once`)
  }
  const flag = (key: string): boolean | EdgeFunctionError => {
    const value = params.get(key)
    if (value === null) return false
    if (value === '1' || value === 'true') return true
    if (value === '0' || value === 'false') return false
    return new EdgeFunctionError(`Query parameter "${key}" must be 1 or 0`)
  }
  const shared = flag('shared')
  if (shared instanceof EdgeFunctionError) return shared
  const replace = flag('replace')
  if (replace instanceof EdgeFunctionError) return replace
  const name = params.get('name')
  if (shared) {
    if (name !== null) return new EdgeFunctionError('Send either ?name=<function> or ?shared=1, not both')
    return { kind: 'shared', replace }
  }
  if (replace) return new EdgeFunctionError('`replace` only applies to ?shared=1')
  if (name === null) return new EdgeFunctionError('Send ?name=<function> for a function folder or ?shared=1 for _shared')
  return { kind: 'function', name }
}

/**
 * POST deploys a function, in one of two shapes:
 *  - JSON `{ name, source }`: one `index.ts` (the original path, unchanged).
 *  - A `.tar.gz` body with `?name=<fn>` (a function folder) or `?shared=1` (the `_shared` folder),
 *    in the layout `supabase functions deploy` uses. See ADR-0004.
 * Either way the function is served at /functions/v1/<name> at once.
 */
export async function POST(request: NextRequest, { params }: RouteContext) {
  const { id } = await params
  // Authorise before reading a byte of a possibly very large body.
  const auth = await requireProjectAccess(request, id, 'project:deploy')
  if ('response' in auth && auth.response) return auth.response

  const contentType = (request.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase()
  const audit = (action: string, metadata: Record<string, unknown>) =>
    recordAudit({
      action,
      organizationId: auth.project.organizationId,
      actorId: auth.session.user.id,
      actorEmail: auth.session.user.email,
      targetType: 'project',
      targetId: id,
      metadata: { ...metadata, ...viaToken(auth) },
    })

  if (ARCHIVE_TYPES.has(contentType)) {
    const upload = parseUpload(new URL(request.url))
    if (upload instanceof EdgeFunctionError) return failure(upload)
    try {
      const archive = await readLimitedBody(request, archiveByteCap(uploadLimits()))
      if (upload.kind === 'shared') {
        // Workers keep imported modules for up to a minute: the runtime restarts inside the deploy's
        // lifecycle slot (onReplaced) so a pause queued behind it cannot be undone by the restart.
        const shared = await deploySharedArchive(auth.project.slug, archive, {
          replace: upload.replace,
          onReplaced: () => restartFunctionsRuntime(auth.project.slug),
        })
        await audit('project.function.shared.deploy', {
          files: shared.files,
          totalFiles: shared.totalFiles,
          sizeBytes: shared.sizeBytes,
          mode: shared.mode,
        })
        return NextResponse.json({ shared }, { status: 201 })
      }
      const fn = await deployFunctionArchive(auth.project.slug, upload.name, archive, {
        onReplaced: () => restartFunctionsRuntime(auth.project.slug),
      })
      await audit('project.function.deploy', { name: fn.name, sizeBytes: fn.sizeBytes, files: fn.files })
      return NextResponse.json({ function: fn }, { status: 201 })
    } catch (error) {
      return failure(error)
    }
  }

  // Every body this route reads is capped while it streams, whatever its content type: the route is
  // outside the middleware (and so its 10 MiB body clone), so nothing else bounds it. The largest
  // valid body is one 512 KiB file that JSON escapes as \u0001 (6 bytes per character, ~3 MiB).
  let body: { name?: unknown; source?: unknown }
  try {
    const raw = await readLimitedBody(request, JSON_BODY_CAP)
    try {
      // TextDecoder drops a leading BOM, as `request.json()` did.
      body = JSON.parse(new TextDecoder().decode(raw))
    } catch {
      return NextResponse.json(
        { error: 'Invalid JSON body. For a multi-file upload send a .tar.gz with Content-Type: application/gzip' },
        { status: 400 }
      )
    }
  } catch (error) {
    return failure(error)
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    return NextResponse.json({ error: 'Invalid JSON body' }, { status: 400 })
  }
  try {
    // A replaced function may still be held by a running worker; the restart drops them so the new
    // code serves, and runs inside the deploy's lifecycle slot.
    const fn = await deployFunction(auth.project.slug, body.name as string, body.source, {
      onReplaced: () => restartFunctionsRuntime(auth.project.slug),
    })
    await audit('project.function.deploy', { name: fn.name, sizeBytes: fn.sizeBytes })
    return NextResponse.json({ function: fn }, { status: 201 })
  } catch (error) {
    return failure(error)
  }
}
