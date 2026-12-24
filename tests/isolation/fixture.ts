import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { prisma } from '@/lib/db'
import { hashApiToken, mintApiToken } from '@/lib/api-tokens'
import { generateInviteToken } from '@/lib/invitations'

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
  /** Strings that exist only in this tenant. They must never appear in another tenant's response. */
  canaries: string[]
  secretValue: string
}
export interface World {
  A: Tenant
  B: Tenant
  outsider: Actor
  sysadmin: Actor
  tokens: {
    admin: string
    read: string
    revoked: string
    expired: string
    demotedCreator: string
    deletedCreator: string
  }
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
    secretValue,
    canaries: [
      secretValue,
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
  const demoted = await user(`demoted-${hex(3)}@iso.test`, 'admin')
  const tokens = {
    admin: await token(sysadmin.id, 'admin'),
    read: await token(sysadmin.id, 'read'),
    revoked: await token(sysadmin.id, 'admin', { revokedAt: new Date(Date.now() - 1000) }),
    expired: await token(sysadmin.id, 'admin', { expiresAt: new Date(Date.now() - 1000) }),
    demotedCreator: await token(demoted.id, 'admin'),
    deletedCreator: await token(null, 'admin'),
  }
  // The creator loses system authority after minting: the token must die with it.
  await prisma.user.update({ where: { id: demoted.id }, data: { role: 'member' } })
  return { A, B, outsider, sysadmin, tokens, dir }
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
