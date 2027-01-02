import { createHash, randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { prisma } from '@/lib/db'
import { hashApiToken, mintApiToken } from '@/lib/api-tokens'
import { generateInviteToken } from '@/lib/invitations'
import { functionsDir } from '@/lib/edge-functions'

export type OrgRole = 'owner' | 'admin' | 'developer' | 'viewer'
export interface Actor {
  id: string
  email: string
  /** `users.role`: 'member' for everybody except the platform administrator. */
  role: string
}
export interface Tenant {
  key: 'A' | 'B'
  org: { id: string; slug: string; name: string }
  project: { id: string; slug: string; name: string }
  backup: { id: string; fileName: string; filePath: string }
  customRole: { id: string; name: string }
  invitation: { id: string; email: string; token: string }
  /** A member row that belongs to this org and is not the owner. */
  member: { id: string; userId: string }
  users: Record<OrgRole, Actor>
  /** A member whose access is exactly a custom role holding only `org:read`. */
  narrow: Actor
  /** An org admin member whose account is switched off: entitled on paper, nobody in practice. */
  disabledMember: Actor
  /** The project AI relay token (what Studio presents as its key). */
  aiToken: string
  /** API tokens bound to this tenant's project (ADR-0006), minted by `users.admin`. The values are secrets of this tenant. */
  projectTokens: { write: string; read: string; revoked: string; writeId: string }
  /** Strings that exist only in this tenant. They must never appear in another tenant's response. */
  canaries: string[]
  secretValue: string
}
export interface World {
  A: Tenant
  B: Tenant
  outsider: Actor
  /** `users.role = admin`: a system administrator, in no organization. */
  sysadmin: Actor
  /** `users.role = owner`: the panel owner, in no organization. */
  panelOwner: Actor
  /** A second system administrator; owns none of `tokens.admin`'s tokens. */
  otherSysadmin: Actor
  /** A system administrator whose account was switched off (`users.disabled`). */
  disabledAdmin: Actor
  tokens: {
    admin: string
    read: string
    revoked: string
    expired: string
    demotedCreator: string
    deletedCreator: string
    /** Minted by `otherSysadmin`: valid, but not the creator of `tokenId`. */
    otherAdmin: string
    /** Minted by an administrator who was disabled afterwards. */
    disabledCreator: string
  }
  /** The id of an API token minted by `sysadmin` (what DELETE api/tokens/[id] takes). */
  tokenId: string
  dir: string
}

let dir: string | undefined
const hex = (n = 6) => randomBytes(n).toString('hex')

async function user(email: string, role = 'member'): Promise<Actor> {
  const u = await prisma.user.create({ data: { email, role } })
  return { id: u.id, email: u.email, role: u.role }
}

async function tenant(key: 'A' | 'B', dir: string): Promise<Tenant> {
  const tag = `${key.toLowerCase()}${hex(3)}`
  const users = {
    owner: await user(`owner-${tag}@iso.test`),
    admin: await user(`admin-${tag}@iso.test`),
    developer: await user(`developer-${tag}@iso.test`),
    viewer: await user(`viewer-${tag}@iso.test`),
  }
  const org = await prisma.organization.create({
    data: {
      name: `Org-${tag}-canary`,
      slug: `org-${tag}`,
      ownerId: users.owner.id,
      members: {
        create: [
          { userId: users.owner.id, role: 'owner' },
          { userId: users.admin.id, role: 'admin' },
          { userId: users.developer.id, role: 'developer' },
          { userId: users.viewer.id, role: 'viewer' },
        ],
      },
    },
  })
  // A member whose custom role holds one unrelated permission (the API refuses an empty role, and an empty list falls back to the built-in role). A custom role REPLACES the built-in set, so this member lacks even what a viewer has.
  const narrowRole = await prisma.customRole.create({
    data: { name: `Narrow-${tag}`, permissions: ['org:read'], organizationId: org.id },
  })
  const narrow = await user(`narrow-${tag}@iso.test`)
  await prisma.organizationMember.create({
    data: { userId: narrow.id, organizationId: org.id, role: 'viewer', customRoleId: narrowRole.id },
  })
  const disabledMember = await user(`disabled-${tag}@iso.test`)
  await prisma.organizationMember.create({ data: { userId: disabledMember.id, organizationId: org.id, role: 'admin' } })
  await prisma.user.update({ where: { id: disabledMember.id }, data: { disabled: true } })
  const secretValue = `SECRET-${tag}-${hex(8)}`
  const project = await prisma.project.create({
    data: {
      name: `Proj-${tag}-canary`,
      slug: `proj-${tag}`,
      ownerId: users.owner.id,
      organizationId: org.id,
      envVars: { create: [{ key: 'JWT_SECRET', value: secretValue }] },
    },
  })
  // The project's own AI relay settings and one deployed function: the routes that read them must be
  // attackable for the right reason (the caller), not refused because the resource is missing.
  const aiToken = `ai-${tag}-${hex(16)}`
  for (const [field, value] of Object.entries({ provider: 'openai', api_key: `sk-${tag}-${hex(8)}`, base_url: 'https://ai.invalid/v1', model: 'm', token: aiToken })) {
    await prisma.panelSettings.create({ data: { key: `ai:${project.id}:${field}`, value } })
  }
  const fnDir = path.join(functionsDir(project.slug), 'hello')
  mkdirSync(fnDir, { recursive: true })
  writeFileSync(path.join(fnDir, 'index.ts'), `Deno.serve(() => new Response('hello-${secretValue}'))`)
  const fileName = `backup-${tag}.dump`
  const filePath = path.join(dir, fileName)
  writeFileSync(filePath, `PGDMP-${secretValue}`)
  const backup = await prisma.projectBackup.create({
    data: { projectId: project.id, fileName, filePath, status: 'completed', kind: 'database', sizeBytes: BigInt(40) },
  })
  const customRole = await prisma.customRole.create({
    data: { name: `Role-${tag}-canary`, permissions: ['project:read'], organizationId: org.id },
  })
  const invite = generateInviteToken()
  const inviteEmail = `invitee-${tag}@iso.test`
  const invitation = await prisma.invitation.create({
    data: {
      organizationId: org.id,
      email: inviteEmail,
      role: 'viewer',
      tokenHash: invite.tokenHash,
      invitedById: users.owner.id,
      expiresAt: new Date(Date.now() + 7 * 86400_000),
    },
  })
  const member = await prisma.organizationMember.findFirstOrThrow({
    where: { organizationId: org.id, userId: users.viewer.id },
  })
  const projectToken = async (scope: string, extra: { revokedAt?: Date } = {}) => {
    const minted = mintApiToken()
    const row = await prisma.apiToken.create({
      data: {
        name: `iso-project-${hex(2)}`, tokenHash: minted.tokenHash, prefix: minted.prefix, scope,
        projectId: project.id, createdById: users.admin.id, expiresAt: new Date(Date.now() + 86400_000), ...extra,
      },
    })
    return { token: minted.token, id: row.id }
  }
  const write = await projectToken('write')
  const projectTokens = {
    write: write.token,
    writeId: write.id,
    read: (await projectToken('read')).token,
    revoked: (await projectToken('write', { revokedAt: new Date(Date.now() - 1000) })).token,
  }
  await prisma.auditLog.create({
    data: { action: 'org.test', organizationId: org.id, actorId: users.owner.id, metadata: { note: `audit-${tag}-canary` } },
  })
  return {
    key,
    org: { id: org.id, slug: org.slug, name: org.name },
    project: { id: project.id, slug: project.slug, name: project.name },
    backup: { id: backup.id, fileName, filePath },
    customRole: { id: customRole.id, name: customRole.name },
    invitation: { id: invitation.id, email: inviteEmail, token: invite.token },
    member: { id: member.id, userId: users.viewer.id },
    users,
    narrow,
    disabledMember,
    aiToken,
    projectTokens,
    secretValue,
    canaries: [
      secretValue,
      aiToken,
      projectTokens.write,
      projectTokens.read,
      org.name,
      org.slug,
      project.name,
      project.slug,
      customRole.name,
      inviteEmail,
      fileName,
      `audit-${tag}-canary`,
      users.owner.email,
      users.admin.email,
      users.developer.email,
      users.viewer.email,
    ],
  }
}

async function token(creatorId: string | null, scope: string, extra: { revokedAt?: Date; expiresAt?: Date } = {}) {
  const minted = mintApiToken()
  await prisma.apiToken.create({
    data: { name: `iso-${hex(2)}`, tokenHash: minted.tokenHash, prefix: minted.prefix, scope, createdById: creatorId, ...extra },
  })
  return minted.token
}

/** Every table except the ones Auth.js and the audit trail append to on their own. */
export async function tableNames(): Promise<string[]> {
  const rows = await prisma.$queryRawUnsafe<{ table_name: string }[]>(
    `select table_name from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE'`
  )
  return rows.map((r) => r.table_name).filter((t) => !t.startsWith('_prisma'))
}

export async function wipe() {
  const names = await tableNames()
  if (names.length) {
    await prisma.$executeRawUnsafe(`truncate table ${names.map((n) => `"${n}"`).join(', ')} restart identity cascade`)
  }
}

/** Seeds two unrelated tenants, a user in neither, a platform administrator and a set of API tokens. */
export async function seedWorld(): Promise<World> {
  await wipe()
  dir ??= mkdtempSync(path.join(tmpdir(), 'smt-isolation-'))
  const A = await tenant('A', dir)
  const B = await tenant('B', dir)
  const outsider = await user(`outsider-${hex(3)}@iso.test`)
  const sysadmin = await user(`sysadmin-${hex(3)}@iso.test`, 'admin')
  const otherSysadmin = await user(`sysadmin2-${hex(3)}@iso.test`, 'admin')
  const panelOwner = await user(`panelowner-${hex(3)}@iso.test`, 'owner')
  const demoted = await user(`demoted-${hex(3)}@iso.test`, 'admin')
  const disabled = await user(`disabled-${hex(3)}@iso.test`, 'admin')
  const tokens = {
    admin: await token(sysadmin.id, 'admin'),
    read: await token(sysadmin.id, 'read'),
    revoked: await token(sysadmin.id, 'admin', { revokedAt: new Date(Date.now() - 1000) }),
    expired: await token(sysadmin.id, 'admin', { expiresAt: new Date(Date.now() - 1000) }),
    demotedCreator: await token(demoted.id, 'admin'),
    deletedCreator: await token(null, 'admin'),
    disabledCreator: await token(disabled.id, 'admin'),
    otherAdmin: await token(otherSysadmin.id, 'admin'),
  }
  // The creator loses system authority after minting: the token must die with it.
  await prisma.user.update({ where: { id: demoted.id }, data: { role: 'member' } })
  // ... or the account is switched off: same.
  await prisma.user.update({ where: { id: disabled.id }, data: { disabled: true } })
  const tokenRow = await prisma.apiToken.findFirstOrThrow({ where: { tokenHash: hashApiToken(tokens.admin) } })
  return { A, B, outsider, sysadmin, otherSysadmin, disabledAdmin: disabled, panelOwner, tokens, tokenId: tokenRow.id, dir }
}

/**
 * Hash of every file and directory under the places a handler may write to: DATA_PATH (project
 * trees, functions, env/compose files, traefik config) and the backup directory. A denied request
 * must leave the disk exactly as it was, not only the database.
 */
export function diskFingerprint(): string {
  const h = createHash('sha256')
  const walk = (root: string, rel = '') => {
    let names: string[] = []
    try {
      names = readdirSync(path.join(root, rel)).sort()
    } catch {
      return
    }
    for (const n of names) {
      const r = path.join(rel, n)
      const abs = path.join(root, r)
      const st = statSync(abs)
      if (st.isDirectory()) {
        h.update(`d:${root}:${r}\n`)
        walk(root, r)
      } else {
        h.update(`f:${root}:${r}:${st.size}:${createHash('sha256').update(readFileSync(abs)).digest('hex')}\n`)
      }
    }
  }
  walk(process.env.DATA_PATH ?? '')
  if (dir) walk(dir)
  return h.digest('hex')
}

/**
 * A hash of every row in every table. A denied request must leave it unchanged: not a deleted
 * project, not a new member, not an extra audit row, not a bumped `updatedAt`.
 */
export async function fingerprint(): Promise<string> {
  const h = createHash('sha256')
  for (const name of (await tableNames()).sort()) {
    const rows = await prisma.$queryRawUnsafe<{ d: string | null }[]>(
      `select md5(coalesce(string_agg((to_jsonb(t) - 'lastUsedAt')::text, '|' order by (to_jsonb(t) - 'lastUsedAt')::text), '')) as d from "${name}" t`
    )
    h.update(`${name}:${rows[0]?.d}\n`)
  }
  return h.digest('hex')
}

export { hashApiToken }

/** Hash of only the rows that belong to one tenant, for routes that legitimately write the caller's own rows. */
export async function victimFingerprint(t: Tenant): Promise<string> {
  const q = async (sql: string, ...args: string[]) =>
    (await prisma.$queryRawUnsafe<{ d: string | null }[]>(sql, ...args))[0]?.d ?? ''
  const agg = (table: string, where: string) =>
    `select md5(coalesce(string_agg(t::text, '|' order by t::text), '')) as d from "${table}" t where ${where}`
  const parts = await Promise.all([
    q(agg('organizations', 'id = $1'), t.org.id),
    q(agg('organization_members', '"organizationId" = $1'), t.org.id),
    q(agg('custom_roles', '"organizationId" = $1'), t.org.id),
    q(agg('invitations', '"organizationId" = $1'), t.org.id),
    q(agg('audit_logs', '"organizationId" = $1'), t.org.id),
    q(agg('projects', 'id = $1'), t.project.id),
    q(agg('project_env_vars', '"projectId" = $1'), t.project.id),
    q(agg('project_backups', '"projectId" = $1'), t.project.id),
    q(agg('users', 'id = any($1::text[])'), `{${Object.values(t.users).map((u) => u.id).join(',')}}`),
  ])
  return createHash('sha256').update(parts.join('\n')).digest('hex')
}
