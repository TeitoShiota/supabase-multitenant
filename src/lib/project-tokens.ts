import { NextResponse } from 'next/server'

import {
  ApiTokenError,
  apiTokenErrorResponse,
  bearerToken,
  hashApiToken,
  mintApiToken,
  resolvePlatformActor,
  scopeSatisfies,
} from './api-tokens'
import { forbidden, loadOrgAccess, requireProjectPermission, type OrgAccess } from './access'
import { prisma } from './db'
import { ORG_PERMISSIONS, hasPermission, type Permission } from './authz'

/**
 * Project-scoped API tokens (ADR-0006).
 *
 * A platform token (`api-tokens.ts`) acts as the platform. This one acts on ONE project, for a
 * short allowlist of permissions, so a deploy pipeline can ship a function or set a variable
 * without holding the keys to every tenant.
 *
 * Rules, in the order they are checked:
 *  1. The token's scope is an allowlist (`read`, `write`). A scope string the code does not know,
 *     including `admin`, grants nothing.
 *  2. The token belongs to one project. Another project answers exactly like a missing one.
 *  3. The creator's authority is re-read on every use, in the project's CURRENT organization. The
 *     effective permissions are the scope's set intersected with what the creator holds now, so a
 *     token is never stronger than its creator and dies with the creator's role, membership or
 *     account.
 */

// Same bodies as api-auth's helpers; built here so this module does not load the session stack.
const unauthorized = () => NextResponse.json({ error: 'Unauthorized' }, { status: 401 })
const notFound = (what = 'Project') => NextResponse.json({ error: `${what} not found` }, { status: 404 })

export const PROJECT_TOKEN_SCOPES = ['read', 'write'] as const
export type ProjectTokenScope = (typeof PROJECT_TOKEN_SCOPES)[number]

const SCOPE_PERMISSIONS: ReadonlyMap<string, readonly Permission[]> = new Map<string, readonly Permission[]>([
  ['read', ['project:read']],
  ['write', ['project:read', 'project:deploy', 'env:read', 'env:write']],
])

/** What a scope grants. Anything that is not exactly a known scope grants nothing. */
export function scopePermissions(scope: unknown): Permission[] {
  if (typeof scope !== 'string') return []
  return [...(SCOPE_PERMISSIONS.get(scope) ?? [])]
}

export function isProjectTokenScope(value: unknown): value is ProjectTokenScope {
  return typeof value === 'string' && SCOPE_PERMISSIONS.has(value)
}

type ProjectRow = { id: string; slug: string; name: string; status: string; organizationId: string | null; ownerId: string }

/** What a route handler gets back on success. `tokenId` is set only when a project token was used. */
export interface ProjectAccessGranted {
  project: { id: string; slug: string; name: string; status: string; organizationId: string | null }
  access: OrgAccess
  session: { user: { id: string; email: string } }
  tokenId?: string
  response?: never
}
export type ProjectAccessResult = ProjectAccessGranted | { response: NextResponse; project?: never; access?: never; session?: never; tokenId?: never }

const PROJECT_SELECT = { id: true, slug: true, name: true, status: true, organizationId: true, ownerId: true } as const

/** The person's rights in a project's organization, or null. A project with no organization is its owner's alone. */
async function accessFor(userId: string, project: ProjectRow): Promise<OrgAccess | null> {
  if (!project.organizationId) {
    if (project.ownerId !== userId) return null
    return { organizationId: '', role: 'owner', customRoleId: null, customRoleName: null, permissions: [...ORG_PERMISSIONS], isOwner: true }
  }
  return loadOrgAccess(userId, project.organizationId)
}

/** Audit metadata that names the token behind a request; empty for a session. */
export function viaToken(auth: { tokenId?: string }): { viaToken?: string } {
  return auth.tokenId ? { viaToken: auth.tokenId } : {}
}

function publicProject(p: ProjectRow) {
  return { id: p.id, slug: p.slug, name: p.name, status: p.status, organizationId: p.organizationId }
}

/**
 * Session or project token, for one project and one permission.
 *
 * A `Bearer smbt_...` header decides the request: an unusable token is never rescued by a session
 * cookie, and a header that is not ours (Basic, a JWT, empty) is ignored and the session decides.
 */
export async function requireProjectAccess(
  request: Request,
  projectId: string,
  permission: Permission
): Promise<ProjectAccessResult> {
  const presented = bearerToken(request)
  if (!presented) {
    return requireProjectPermission(request as never, projectId, permission)
  }

  try {
    const record = await prisma.apiToken.findUnique({ where: { tokenHash: hashApiToken(presented) } })
    if (!record) throw new ApiTokenError('Unknown API token')
    if (record.revokedAt) throw new ApiTokenError('This API token has been revoked', 403)
    if (record.expiresAt && record.expiresAt.getTime() < Date.now()) throw new ApiTokenError('This API token has expired', 403)
    if (!record.projectId) {
      throw new ApiTokenError('This is a platform token; these routes take a project token or a panel session', 403)
    }
    const granted = scopePermissions(record.scope)
    if (granted.length === 0) throw new ApiTokenError('This API token has no usable scope', 403)

    // Another project's id must look like a project that does not exist.
    if (record.projectId !== projectId) return { response: notFound('Project') }
    const project = await prisma.project.findUnique({ where: { id: projectId }, select: PROJECT_SELECT })
    if (!project) return { response: notFound('Project') }

    const creator = record.createdById ? await prisma.user.findUnique({ where: { id: record.createdById } }) : null
    if (!creator) throw new ApiTokenError('The account that minted this token no longer exists', 403)
    if (creator.disabled) throw new ApiTokenError('The account that minted this token is disabled', 403)

    const access = await accessFor(creator.id, project)
    if (!access) throw new ApiTokenError('The account that minted this token no longer has access to this project', 403)

    const effective = granted.filter((p) => hasPermission(access.permissions, p))
    if (!hasPermission(effective, permission)) return { response: forbidden(permission) }

    await Promise.resolve()
      .then(() => prisma.apiToken.update({ where: { id: record.id }, data: { lastUsedAt: new Date() } }))
      .catch(() => undefined)

    return {
      project: publicProject(project),
      access,
      session: { user: { id: creator.id, email: creator.email ?? '' } },
      tokenId: record.id,
    }
  } catch (error) {
    if (error instanceof ApiTokenError) return { response: apiTokenErrorResponse(error) as NextResponse }
    throw error
  }
}

/**
 * Who may mint, list and revoke a project's tokens: `project:update` in the project's organization,
 * held by a person. That person is the panel session, or the creator behind a platform `admin`
 * token. A project token never passes (no self-renewing credentials), and platform authority
 * (`users.role`) is not organization authority.
 */
export async function requireProjectTokenManager(request: Request, projectId: string): Promise<ProjectAccessResult> {
  if (!bearerToken(request)) {
    return requireProjectPermission(request as never, projectId, 'project:update')
  }
  try {
    // A project token is refused inside resolvePlatformActor.
    const actor = await resolvePlatformActor(request)
    if (!actor) return { response: unauthorized() }
    if (!scopeSatisfies(actor.scope, 'admin')) {
      throw new ApiTokenError(`This token has scope "${actor.scope}"; "admin" is required`, 403)
    }
    const project = await prisma.project.findUnique({ where: { id: projectId }, select: PROJECT_SELECT })
    if (!project) return { response: notFound('Project') }
    const access = await accessFor(actor.userId, project)
    if (!access || !hasPermission(access.permissions, 'project:update')) return { response: forbidden('project:update') }
    return { project: publicProject(project), access, session: { user: { id: actor.userId, email: actor.email } }, tokenId: actor.tokenId }
  } catch (error) {
    if (error instanceof ApiTokenError) return { response: apiTokenErrorResponse(error) as NextResponse }
    throw error
  }
}

// ---------------------------------------------------------------------------------------------
// Minting, listing, revoking
// ---------------------------------------------------------------------------------------------

export const PROJECT_TOKEN_DEFAULT_DAYS = 90
export const PROJECT_TOKEN_MAX_DAYS = 365
export const PROJECT_TOKEN_MAX_LIVE = 50
export const PROJECT_TOKEN_NAME_MAX = 80

export class ProjectTokenInputError extends Error {
  constructor(
    message: string,
    readonly status: number = 400
  ) {
    super(message)
    this.name = 'ProjectTokenInputError'
  }
}

export interface MintInput {
  name: string
  scope: ProjectTokenScope
  expiresInDays: number
}

/** Strict body parsing: only `name`, `scope`, `expiresInDays`, each of the right type. */
export function parseMintBody(body: unknown): MintInput {
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new ProjectTokenInputError('The body must be a JSON object')
  }
  const record = body as Record<string, unknown>
  for (const key of Object.keys(record)) {
    if (!['name', 'scope', 'expiresInDays'].includes(key)) throw new ProjectTokenInputError(`Unknown field "${key}"`)
  }
  const name = record.name
  if (typeof name !== 'string') throw new ProjectTokenInputError('name is required')
  const trimmed = name.trim()
  if (trimmed.length < 1 || Array.from(trimmed).length > PROJECT_TOKEN_NAME_MAX) {
    throw new ProjectTokenInputError(`name must be 1 to ${PROJECT_TOKEN_NAME_MAX} characters`)
  }
  // Control, format (bidi overrides, zero-width) and line/paragraph separators would make a name
  // that looks like another one in the token list, or that breaks a log line.
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\p{Co}\p{Cn}]/u.test(trimmed)) {
    throw new ProjectTokenInputError('name must not contain control or invisible characters')
  }
  const scope = record.scope
  if (!isProjectTokenScope(scope)) {
    throw new ProjectTokenInputError(`scope must be one of ${PROJECT_TOKEN_SCOPES.join(', ')}`)
  }
  let days = PROJECT_TOKEN_DEFAULT_DAYS
  if ('expiresInDays' in record) {
    const value = record.expiresInDays
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 1 || value > PROJECT_TOKEN_MAX_DAYS) {
      throw new ProjectTokenInputError(`expiresInDays must be a whole number from 1 to ${PROJECT_TOKEN_MAX_DAYS}`)
    }
    days = value
  }
  return { name: trimmed, scope, expiresInDays: days }
}

export interface ProjectTokenListing {
  id: string
  name: string
  prefix: string
  scope: string
  createdById: string | null
  createdAt: Date
  lastUsedAt: Date | null
  expiresAt: Date | null
  revokedAt: Date | null
}

export const LISTING_SELECT = {
  id: true, name: true, prefix: true, scope: true, createdById: true,
  createdAt: true, lastUsedAt: true, expiresAt: true, revokedAt: true,
} as const

/**
 * Mint a token for `projectId` on behalf of `creatorId`, who must hold every permission of the
 * scope in `access` (nobody can mint a token stronger than themselves). The live-token cap and the
 * insert share one serializable transaction, so two parallel mints cannot both slip under it.
 */
export async function createProjectToken(
  projectId: string,
  creatorId: string,
  access: OrgAccess,
  input: MintInput
): Promise<{ token: string; record: ProjectTokenListing }> {
  const missing = scopePermissions(input.scope).filter((p) => !hasPermission(access.permissions, p))
  if (missing.length > 0) {
    throw new ProjectTokenInputError(`You cannot mint a "${input.scope}" token: your role lacks ${missing.join(', ')}`, 403)
  }
  const { token, tokenHash, prefix } = mintApiToken()
  const now = new Date()
  try {
    const record = await prisma.$transaction(
      async (tx) => {
        const live = await tx.apiToken.count({
          where: { projectId, revokedAt: null, OR: [{ expiresAt: null }, { expiresAt: { gt: now } }] },
        })
        if (live >= PROJECT_TOKEN_MAX_LIVE) {
          throw new ProjectTokenInputError(`This project already has ${PROJECT_TOKEN_MAX_LIVE} live tokens; revoke one first`, 409)
        }
        return tx.apiToken.create({
          data: {
            name: input.name,
            tokenHash,
            prefix,
            scope: input.scope,
            projectId,
            createdById: creatorId,
            expiresAt: new Date(now.getTime() + input.expiresInDays * 86_400_000),
          },
          select: LISTING_SELECT,
        })
      },
      { isolationLevel: 'Serializable' }
    )
    return { token, record }
  } catch (error) {
    if (error instanceof ProjectTokenInputError) throw error
    // Postgres serialization failure or deadlock under a parallel mint: the caller can simply retry.
    const code = (error as { code?: string } | null)?.code
    if (code === 'P2034') throw new ProjectTokenInputError('Another token was being created at the same time; try again', 409)
    throw error
  }
}

export async function listProjectTokens(projectId: string): Promise<ProjectTokenListing[]> {
  return prisma.apiToken.findMany({ where: { projectId }, orderBy: { createdAt: 'desc' }, select: LISTING_SELECT })
}

/** Revoke one token of this project. The lookup is scoped by project: another project's id is "not found". */
export async function revokeProjectToken(projectId: string, tokenId: string): Promise<ProjectTokenListing | null> {
  const existing = await prisma.apiToken.findFirst({ where: { id: tokenId, projectId }, select: { id: true, revokedAt: true } })
  if (!existing) return null
  if (existing.revokedAt) {
    return prisma.apiToken.findFirst({ where: { id: tokenId, projectId }, select: LISTING_SELECT })
  }
  // The project is part of the write, not only of the read: the row cannot be re-pointed in between.
  await prisma.apiToken.updateMany({ where: { id: tokenId, projectId, revokedAt: null }, data: { revokedAt: new Date() } })
  return prisma.apiToken.findFirst({ where: { id: tokenId, projectId }, select: LISTING_SELECT })
}
