import type { Tenant, World } from './fixture'
import type { Entitled } from './entitled'

/**
 * Every HTTP route the panel exposes, and what the isolation suite does to it.
 *
 * `coverage.test.ts` walks `src/app/**\/route.ts` and fails when a route+method is missing here, so a
 * new route cannot ship without somebody deciding how it is attacked (or why it is exempt).
 *
 * Kinds
 *  - tenant         acts on one tenant's resource. Another org's owner/admin, a user in no org and an
 *                   anonymous caller must all be refused, and the refusal must have no effect.
 *  - platform       platform-administrator only (session role, or API token). Members of any org,
 *                   non-admin sessions and every flavour of unusable token must be refused.
 *  - platform-wide  acts on every tenant at once (host metrics, backup-all, gateway sync). No org
 *                   role, however high, is platform authority.
 *  - self           acts only on the caller's own data. Nothing of another tenant may show up.
 *  - public         reachable without a session on purpose; listed with the reason.
 *  - exempt         not an HTTP surface of ours (Auth.js) or covered elsewhere; reason required.
 */
export type Kind = 'tenant' | 'platform' | 'platform-wide' | 'self' | 'public' | 'exempt'

export interface Call {
  /** Values for `[param]` segments of the route template. */
  params?: Record<string, string | string[]>
  query?: string
  body?: unknown
  rawBody?: string
  headers?: Record<string, string>
  /** The call mixes in a resource of the attacker's own tenant: only attackers that have one run it. */
  needsOwn?: boolean
}

export interface Entry {
  kind: Kind
  /** What the route needs when it is working as designed (documentation that lands in the report). */
  guard: string
  reason?: string
  calls?: (victim: Tenant, own: Tenant, world: World) => Call[]
  /** Statuses that count as "refused". Default 401/403/404. */
  denied?: number[]
  /**
   * Who passes the guard, when the default for the guard flavour (see entitled.ts) is wrong. Every attack
   * call is also made by this caller as a positive control: it must NOT be refused.
   */
  entitled?: (victim: Tenant, world: World) => Entitled
  /** Only the account that minted the resource may use the route (a token revoking itself): adds the other admin's token as attacker. */
  creatorOnly?: boolean
  /** The route re-reads `users.disabled` itself, not only through the session: adds a disabled admin whose session is still presented. */
  recheckDisabled?: boolean
  /** Read-only side effects that are not an effect on a tenant (e.g. a status refresh). Matches the recorded call. */
  allowEffects?: RegExp
  /** Values of the victim that the route discloses on purpose to a caller who holds the credential. */
  allowLeak?: (victim: Tenant) => string[]
  /** Open hole found by this suite: the matching test is `it.fails` until the route is fixed. */
  knownGap?: string
  /**
   * The route also takes a project API token (ADR-0006) of this scope or stronger. The suite then
   * attacks it with the victim's weaker and revoked tokens; every other tenant route is attacked with
   * the victim's own write token, which must be refused there.
   */
  projectToken?: 'read' | 'write'
}

const T = (t: Tenant) => ({ id: t.project.id })

/**
 * The request aimed straight at `victim`'s project.
 *
 * Identifier-swap variants (own resource in the URL, the victim's id in the body or a sub-path) are
 * written out per route below, only where the route really reads a second identifier: an "own project
 * in the URL" call on a route with no second id is an authorised call and proves nothing.
 */
function projectCalls(build: (t: Tenant) => Omit<Call, 'params'> & { params?: Record<string, string> }) {
  return (victim: Tenant): Call[] => [{ ...build(victim), params: { ...T(victim), ...(build(victim).params ?? {}) } }]
}

const org = (t: Tenant, extra: Record<string, string> = {}) => ({ orgId: t.org.id, ...extra })

export const manifest: Record<string, Entry> = {
  // ---------------------------------------------------------------- projects (tenant)
  'DELETE api/projects/[id]': { kind: 'tenant', guard: 'project:delete', calls: projectCalls(() => ({})) },
  'PATCH api/projects/[id]': { kind: 'tenant', guard: 'project:update', calls: projectCalls(() => ({ body: { name: 'pwned', description: 'pwned' } })) },
  'GET api/projects/[id]/ai': { kind: 'tenant', guard: 'env:read', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/ai': { kind: 'tenant', guard: 'env:write', calls: projectCalls(() => ({ body: { provider: 'openai', model: 'x', apiKey: 'k' } })) },
  'GET api/projects/[id]/auth/providers': { kind: 'tenant', guard: 'env:read', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/auth/providers': { kind: 'tenant', guard: 'env:write', calls: projectCalls(() => ({ body: { provider: 'github', enabled: true, clientId: 'x', secret: 'y' } })) },
  'GET api/projects/[id]/auth/mfa': { kind: 'tenant', guard: 'env:read', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/auth/mfa': { kind: 'tenant', guard: 'env:write', calls: projectCalls(() => ({ body: { totpEnrollEnabled: true, totpVerifyEnabled: true, maxEnrolledFactors: 3 } })) },
  'POST api/projects/[id]/auth/users': { kind: 'tenant', guard: 'platform admin (token or session)', calls: projectCalls(() => ({ body: { email: 'x@y.test', password: 'Passw0rd!x' } })) },
  'GET api/projects/[id]/backups': { kind: 'tenant', guard: 'backup:read', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/backups': { kind: 'tenant', guard: 'backup:create', calls: projectCalls(() => ({ body: {} })) },
  'DELETE api/projects/[id]/backups/[backupId]': {
    kind: 'tenant',
    guard: 'backup:delete',
    calls: (v, own) => [
      { params: { id: v.project.id, backupId: v.backup.id } },
      // Own project in the URL, the victim's backup id: the lookup must be scoped by project.
      { params: { id: own.project.id, backupId: v.backup.id }, needsOwn: true },
    ],
  },
  'GET api/projects/[id]/backups/[backupId]': {
    kind: 'tenant',
    guard: 'backup:read',
    calls: (v, own) => [
      { params: { id: v.project.id, backupId: v.backup.id } },
      { params: { id: own.project.id, backupId: v.backup.id }, needsOwn: true },
    ],
  },
  'GET api/projects/[id]/backups/[backupId]/download': {
    kind: 'tenant',
    guard: 'backup:restore',
    calls: (v, own) => [
      { params: { id: v.project.id, backupId: v.backup.id } },
      { params: { id: own.project.id, backupId: v.backup.id }, needsOwn: true },
    ],
  },
  'POST api/projects/[id]/backups/[backupId]/restore': {
    kind: 'tenant',
    guard: 'backup:restore on the source AND the target project',
    calls: (v, own) => [
      { params: { id: v.project.id, backupId: v.backup.id }, body: { overwrite: true } },
      { params: { id: own.project.id, backupId: v.backup.id }, body: { overwrite: true }, needsOwn: true },
      // The attacker's own backup, restored over the victim's database.
      { params: { id: own.project.id, backupId: own.backup.id }, body: { targetProjectId: v.project.id, overwrite: true }, needsOwn: true },
      { params: { id: v.project.id, backupId: v.backup.id }, body: { targetProjectId: own.project.id, overwrite: true }, needsOwn: true },
    ],
  },
  'POST api/projects/[id]/backups/import': {
    kind: 'tenant',
    guard: 'backup:create',
    calls: projectCalls(() => ({ rawBody: 'PGDMP-evil', query: 'sha256=' + '0'.repeat(64) + '&kind=database' })),
  },
  'GET api/projects/[id]/credentials': { kind: 'tenant', guard: 'platform admin (token or session)', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/deploy': { kind: 'tenant', guard: 'project:deploy', calls: projectCalls(() => ({ body: {} })) },
  'DELETE api/projects/[id]/domain': { kind: 'tenant', guard: 'project:update', calls: projectCalls(() => ({ body: { which: 'api' } })) },
  'GET api/projects/[id]/domain': { kind: 'tenant', guard: 'project:read', calls: projectCalls(() => ({})) },
  'PUT api/projects/[id]/domain': { kind: 'tenant', guard: 'project:update', calls: projectCalls(() => ({ body: { domain: 'evil.example.test' } })) },
  'GET api/projects/[id]/env': { kind: 'tenant', guard: 'env:read', projectToken: 'write', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/env': { kind: 'tenant', guard: 'env:write', projectToken: 'write', calls: projectCalls(() => ({ body: { key: 'JWT_SECRET', value: 'pwned', vars: { JWT_SECRET: 'pwned' } } })) },
  'GET api/projects/[id]/functions': { kind: 'tenant', guard: 'project:read', projectToken: 'read', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/functions': { kind: 'tenant', guard: 'project:deploy', projectToken: 'write', calls: projectCalls(() => ({ body: { name: 'evil', source: 'Deno.serve(()=>new Response("x"))' } })) },
  'DELETE api/projects/[id]/functions/[name]': { kind: 'tenant', guard: 'project:deploy', projectToken: 'write', calls: projectCalls(() => ({ params: { name: 'hello' } })) },
  'GET api/projects/[id]/functions/[name]': { kind: 'tenant', guard: 'project:deploy', projectToken: 'write', calls: projectCalls(() => ({ params: { name: 'hello' } })) },
  'GET api/projects/[id]/functions/env': { kind: 'tenant', guard: 'env:read', projectToken: 'write', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/functions/env': { kind: 'tenant', guard: 'env:write', projectToken: 'write', calls: projectCalls(() => ({ body: { key: 'K', value: 'v' } })) },
  'POST api/projects/[id]/keys/rotate': { kind: 'tenant', guard: 'project:deploy', calls: projectCalls(() => ({ body: {} })) },
  'GET api/projects/[id]/logs': { kind: 'tenant', guard: 'project:deploy', calls: projectCalls(() => ({ query: 'service=db' })) },
  'POST api/projects/[id]/pause': { kind: 'tenant', guard: 'project:deploy', calls: projectCalls(() => ({})) },
  'GET api/projects/[id]/progress': { kind: 'tenant', guard: 'platform read (token or session)', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/resume': { kind: 'tenant', guard: 'project:deploy', calls: projectCalls(() => ({})) },
  'GET api/projects/[id]/services': { kind: 'tenant', guard: 'project:read', calls: projectCalls(() => ({})) },
  'GET api/projects/[id]/security-advisor': { kind: 'tenant', guard: 'db:inspect', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/services': { kind: 'tenant', guard: 'project:deploy', calls: projectCalls(() => ({ body: { groups: ['storage'] } })) },
  'POST api/projects/[id]/sql': { kind: 'tenant', guard: 'platform admin (token or session)', calls: projectCalls(() => ({ body: { query: 'select 1' } })) },
  'GET api/projects/[id]/storage/buckets': { kind: 'tenant', guard: 'project:read', calls: projectCalls(() => ({})) },
  // Project API tokens (ADR-0006): minted and revoked by a person holding project:update, never by a project token.
  'GET api/projects/[id]/tokens': { kind: 'tenant', guard: 'project:update', calls: projectCalls(() => ({})) },
  'POST api/projects/[id]/tokens': { kind: 'tenant', guard: 'project:update', calls: projectCalls(() => ({ body: { name: 'evil', scope: 'write' } })) },
  'DELETE api/projects/[id]/tokens/[tokenId]': { kind: 'tenant', guard: 'project:update', calls: projectCalls((v) => ({ params: { tokenId: v.projectTokens.writeId } })) },
  'POST api/projects/[id]/storage/buckets': { kind: 'tenant', guard: 'project:deploy', calls: projectCalls(() => ({ body: { name: 'evil' } })) },
  'GET api/projects/[id]/storage/objects': { kind: 'tenant', guard: 'project:read', calls: projectCalls(() => ({ query: 'bucket=x' })) },
  'POST api/projects/[id]/storage/objects': { kind: 'tenant', guard: 'project:deploy', calls: projectCalls(() => ({ body: { bucket: 'x', path: 'a' } })) },
  'GET api/projects/[id]/usage': { kind: 'tenant', guard: 'analytics:read', calls: projectCalls(() => ({})) },

  // ---------------------------------------------------------------- organizations (tenant)
  'DELETE api/organizations/[orgId]': { kind: 'tenant', guard: 'org:delete', calls: (v) => [{ params: org(v) }] },
  'GET api/organizations/[orgId]': { kind: 'tenant', guard: 'org:read', calls: (v) => [{ params: org(v) }] },
  'PATCH api/organizations/[orgId]': { kind: 'tenant', guard: 'org:update', calls: (v) => [{ params: org(v), body: { name: 'pwned' } }] },
  'GET api/organizations/[orgId]/audit': { kind: 'tenant', guard: 'audit:read', calls: (v) => [{ params: org(v) }] },
  'GET api/organizations/[orgId]/audit/export': { kind: 'tenant', guard: 'audit:read', calls: (v) => [{ params: org(v) }, { params: org(v), query: 'format=json&organizationId=other' }] },
  'GET api/organizations/[orgId]/invitations': { kind: 'tenant', guard: 'member:read', calls: (v) => [{ params: org(v) }] },
  'POST api/organizations/[orgId]/invitations': {
    kind: 'tenant',
    guard: 'member:invite',
    calls: (v, own) => [
      { params: org(v), body: { email: 'mallory@iso.test', role: 'owner' } },
      // Own org in the URL, the victim's custom role in the body.
      { params: org(own), body: { email: 'mallory@iso.test', role: 'viewer', customRoleId: v.customRole.id }, needsOwn: true },
    ],
  },
  'DELETE api/organizations/[orgId]/invitations/[invitationId]': {
    kind: 'tenant',
    guard: 'member:invite',
    calls: (v, own) => [
      { params: org(v, { invitationId: v.invitation.id }) },
      { params: org(own, { invitationId: v.invitation.id }), needsOwn: true },
    ],
  },
  'POST api/organizations/[orgId]/leave': { kind: 'tenant', guard: 'must be a member of the org', calls: (v) => [{ params: org(v) }] },
  'GET api/organizations/[orgId]/members': { kind: 'tenant', guard: 'member:read', calls: (v) => [{ params: org(v) }] },
  'POST api/organizations/[orgId]/members': {
    kind: 'tenant',
    guard: 'member:invite',
    calls: (v, own, w) => [
      { params: org(v), body: { email: w.A.users.owner.email, role: 'owner' } },
      { params: org(own), body: { email: w.outsider.email, role: 'viewer', customRoleId: v.customRole.id }, needsOwn: true },
    ],
  },
  'DELETE api/organizations/[orgId]/members/[memberId]': {
    kind: 'tenant',
    guard: 'member:remove',
    calls: (v, own) => [
      { params: org(v, { memberId: v.member.id }) },
      { params: org(own, { memberId: v.member.id }), needsOwn: true },
    ],
  },
  'PATCH api/organizations/[orgId]/members/[memberId]': {
    kind: 'tenant',
    guard: 'member:update',
    calls: (v, own) => [
      { params: org(v, { memberId: v.member.id }), body: { role: 'admin' } },
      { params: org(own, { memberId: v.member.id }), body: { role: 'admin' }, needsOwn: true },
      { params: org(own, { memberId: own.member.id }), body: { role: 'viewer', customRoleId: v.customRole.id }, needsOwn: true },
    ],
  },
  'GET api/organizations/[orgId]/roles': { kind: 'tenant', guard: 'role:read', calls: (v) => [{ params: org(v) }] },
  'POST api/organizations/[orgId]/roles': { kind: 'tenant', guard: 'role:manage', calls: (v) => [{ params: org(v), body: { name: 'evil', permissions: ['project:read'] } }] },
  'DELETE api/organizations/[orgId]/roles/[roleId]': {
    kind: 'tenant',
    guard: 'role:manage',
    calls: (v, own) => [
      { params: org(v, { roleId: v.customRole.id }) },
      { params: org(own, { roleId: v.customRole.id }), needsOwn: true },
    ],
  },
  'GET api/organizations/[orgId]/roles/[roleId]': {
    kind: 'tenant',
    guard: 'role:read',
    calls: (v, own) => [
      { params: org(v, { roleId: v.customRole.id }) },
      { params: org(own, { roleId: v.customRole.id }), needsOwn: true },
    ],
  },
  'PATCH api/organizations/[orgId]/roles/[roleId]': {
    kind: 'tenant',
    guard: 'role:manage',
    calls: (v, own) => [
      { params: org(v, { roleId: v.customRole.id }), body: { name: 'pwned', permissions: ['project:read'] } },
      { params: org(own, { roleId: v.customRole.id }), body: { name: 'pwned', permissions: ['project:read'] }, needsOwn: true },
    ],
  },
  'POST api/organizations/[orgId]/transfer': {
    kind: 'tenant',
    guard: 'org owner only',
    calls: (v, own, w) => [
      { params: org(v), body: { memberId: v.member.id } },
      { params: org(v), body: { memberId: w.A.member.id } },
      { params: org(own), body: { memberId: v.member.id }, needsOwn: true },
    ],
  },

  // ---------------------------------------------------------------- platform API (admin session or token)
  'DELETE api/platform/organizations/[id]': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: { id: v.org.id } }] },
  'GET api/platform/organizations': { kind: 'platform', guard: 'read', calls: () => [{}] },
  'POST api/platform/organizations': { kind: 'platform', guard: 'admin', calls: () => [{ body: { name: 'evil' } }] },
  'GET api/platform/projects': { kind: 'platform', guard: 'read', calls: () => [{}] },
  'POST api/platform/projects': { kind: 'platform', guard: 'admin', calls: (v) => [{ body: { name: 'evil', organizationId: v.org.id } }] },
  'DELETE api/platform/projects/[id]': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v) }] },
  'GET api/platform/projects/[id]': { kind: 'platform', guard: 'read', calls: (v) => [{ params: T(v) }] },
  'GET api/platform/projects/[id]/auth/providers': { kind: 'platform', guard: 'read', calls: (v) => [{ params: T(v) }] },
  'GET api/platform/projects/[id]/auth/mfa': { kind: 'platform', guard: 'read', calls: (v) => [{ params: T(v) }] },
  'POST api/platform/projects/[id]/auth/mfa': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v), body: { totpEnrollEnabled: true, totpVerifyEnabled: true, maxEnrolledFactors: 3 } }] },
  'POST api/platform/projects/[id]/auth/providers': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v), body: { provider: 'github', enabled: true } }] },
  'GET api/platform/projects/[id]/backups': { kind: 'platform', guard: 'read', calls: (v) => [{ params: T(v) }] },
  'POST api/platform/projects/[id]/backups': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v), body: {} }] },
  'GET api/platform/projects/[id]/backups/[backupId]/download': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: { id: v.project.id, backupId: v.backup.id } }] },
  'POST api/platform/projects/[id]/backups/[backupId]/restore': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: { id: v.project.id, backupId: v.backup.id }, body: { overwrite: true } }] },
  'POST api/platform/projects/[id]/backups/import': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v), rawBody: 'PGDMP-evil', query: 'sha256=' + '0'.repeat(64) }] },
  'GET api/platform/backups/status': { kind: 'platform', guard: 'read', calls: () => [{}] },
  'POST api/platform/backups/alert-test': { kind: 'platform', guard: 'admin', calls: () => [{ body: {} }] },
  'POST api/platform/projects/[id]/deploy': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v), body: {} }] },
  'GET api/platform/projects/[id]/logs': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v) }] },
  'POST api/platform/projects/[id]/pause': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v) }] },
  'POST api/platform/projects/[id]/resume': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v) }] },
  'GET api/platform/projects/[id]/security-advisor': { kind: 'platform', guard: 'admin', calls: (v) => [{ params: T(v) }] },
  'GET api/platform/projects/[id]/usage': { kind: 'platform', guard: 'read', calls: (v) => [{ params: T(v) }] },
  'GET api/tokens': { kind: 'platform', guard: 'read', calls: () => [{}] },
  'POST api/tokens': { kind: 'platform', guard: 'admin', calls: () => [{ body: { name: 'evil', scope: 'admin' } }] },
  'DELETE api/tokens/[id]': { kind: 'platform', guard: 'admin', calls: (_v, _o, w) => [{ params: { id: w.tokenId } }], creatorOnly: true },

  // ---------------------------------------------------------------- platform-wide (system level)
  'POST api/gateway/sync': { kind: 'platform-wide', guard: 'system administrator (users.role owner|admin)', calls: () => [{ body: {} }], recheckDisabled: true },
  'POST api/external-db/sync': { kind: 'platform-wide', guard: 'system administrator (users.role owner|admin)', calls: () => [{ body: {} }], recheckDisabled: true },
  'GET api/system/check': { kind: 'platform-wide', guard: 'system administrator', calls: () => [{}], knownGap: 'any signed-in user may run the host Docker check (and `docker pull`)' },
  'GET api/system/metrics': { kind: 'platform-wide', guard: 'system administrator', calls: () => [{}], knownGap: 'any signed-in user may read host-wide container metrics' },
  'GET api/system/backups/run': { kind: 'public', guard: 'none', reason: 'static hint text, no data' },
  'POST api/system/backups/run': {
    kind: 'platform-wide',
    guard: 'system administrator, or the BACKUP_CRON_TOKEN header',
    calls: () => [{ body: {} }, { body: { includeStorage: true } }, { body: {}, headers: { 'x-backup-token': '' } }, { body: {}, headers: { 'x-backup-token': 'guess' } }],
    knownGap: 'any signed-in user may start a backup run of every tenant',
  },
  'POST api/projects/initialize': { kind: 'platform-wide', guard: 'panel owner (users.role owner)', calls: () => [{ body: {} }] },
  'DELETE api/settings/panel-domain': { kind: 'platform-wide', guard: 'panel owner', calls: () => [{}] },
  'GET api/settings/panel-domain': { kind: 'self', guard: 'signed in', calls: () => [{}], reason: 'the panel own domain is config every signed-in user sees; PUT/DELETE are panel-owner only' },
  'PUT api/settings/panel-domain': { kind: 'platform-wide', guard: 'panel owner', calls: () => [{ body: { domain: 'evil.example.test' } }] },

  // ---------------------------------------------------------------- the Studio gateway
  'DELETE gateway/studio/[slug]/[[...rest]]': { kind: 'tenant', guard: 'project:read on the project the slug names', calls: (v) => [{ params: { slug: v.project.slug, rest: ['api', 'platform', 'projects'] } }], knownGap: 'any signed-in user reaches any project Studio' },
  'GET gateway/studio/[slug]/[[...rest]]': { kind: 'tenant', guard: 'project:read on the project the slug names', calls: (v) => [{ params: { slug: v.project.slug, rest: ['project', 'default'] } }], knownGap: 'any signed-in user reaches any project Studio' },
  'PATCH gateway/studio/[slug]/[[...rest]]': { kind: 'tenant', guard: 'project:read on the project the slug names', calls: (v) => [{ params: { slug: v.project.slug, rest: ['api', 'x'] } }], knownGap: 'any signed-in user reaches any project Studio' },
  'POST gateway/studio/[slug]/[[...rest]]': { kind: 'tenant', guard: 'project:read on the project the slug names', calls: (v) => [{ params: { slug: v.project.slug, rest: ['api', 'pg-meta', 'default', 'query'] }, body: { query: 'select 1' } }], knownGap: 'any signed-in user reaches any project Studio' },
  'PUT gateway/studio/[slug]/[[...rest]]': { kind: 'tenant', guard: 'project:read on the project the slug names', calls: (v) => [{ params: { slug: v.project.slug, rest: ['api', 'x'] } }], knownGap: 'any signed-in user reaches any project Studio' },

  // ---------------------------------------------------------------- the project AI relay
  'POST api/ai/[projectId]/v1/[...path]': {
    kind: 'tenant',
    guard: 'the project internal token as Bearer',
    entitled: (v) => ({ as: null, headers: { authorization: `Bearer ${v.aiToken}` } }),
    calls: (v, own) => [
      { params: { projectId: v.project.id, path: ['responses'] }, body: { model: 'x', input: 'hi' } },
      { params: { projectId: v.project.id, path: ['responses'] }, body: { model: 'x' }, headers: { authorization: 'Bearer ' } },
      { params: { projectId: v.project.id, path: ['responses'] }, body: { model: 'x' }, headers: { authorization: `Bearer ${own.project.id}` }, needsOwn: true },
    ],
  },

  // ---------------------------------------------------------------- self-scoped (the caller's own data)
  'PATCH api/account': { kind: 'self', guard: 'signed in; edits only the caller', calls: (v) => [{ body: { name: 'x', email: v.users.owner.email } }] },
  'POST api/account/password': { kind: 'self', guard: 'signed in; edits only the caller', calls: (v) => [{ body: { currentPassword: 'x', newPassword: 'Passw0rd!xyz', userId: v.users.owner.id } }] },
  'GET api/account/mfa': { kind: 'self', guard: 'signed in; reports only the caller', calls: () => [{}] },
  'POST api/account/mfa': { kind: 'self', guard: 'signed in; acts only on the caller, password (+ code) re-checked', calls: (v) => [{ body: { action: 'start', password: 'x', userId: v.users.owner.id } }, { body: { action: 'disable', password: 'x', code: '123456', userId: v.users.owner.id } }] },
  'GET api/me/landing': { kind: 'self', guard: 'signed in', calls: () => [{}] },
  'GET api/organizations': { kind: 'self', guard: 'signed in; lists only the caller\'s orgs', calls: () => [{}] },
  'POST api/organizations': { kind: 'self', guard: 'signed in; the caller becomes the owner', calls: () => [{ body: { name: 'Brand new org' } }] },
  'GET api/projects': { kind: 'self', guard: 'signed in; lists only reachable projects', calls: () => [{}], allowEffects: /^exec: docker ps /, reason: 'refreshes container status with a read-only docker ps' },
  'POST api/projects': { kind: 'self', guard: 'project:create in the target org', calls: (v) => [{ body: { name: 'evil', organizationId: v.org.id } }] },
  'GET api/search': { kind: 'self', guard: 'signed in; searches only reachable resources', calls: (v) => [{ query: `q=${encodeURIComponent(v.project.name.slice(0, 6))}` }, { query: 'q=canary' }, { query: 'q=%25' }] },
  'POST api/invitations/accept': {
    kind: 'self',
    guard: 'signed in as the invited e-mail address',
    calls: (v) => [{ body: { token: v.invitation.token } }],
    denied: [401, 403, 404, 409],
    allowLeak: (v) => [v.invitation.email],
    reason: 'a signed-in holder of the link is told which address it was issued to (409), so they can switch account; the token is the credential',
  },

  // ---------------------------------------------------------------- public / exempt
  'GET api/auth/[...nextauth]': { kind: 'exempt', guard: 'Auth.js', reason: 'Auth.js handler: sessions, CSRF, OAuth callbacks' },
  'POST api/auth/[...nextauth]': { kind: 'exempt', guard: 'Auth.js', reason: 'Auth.js handler: sessions, CSRF, OAuth callbacks' },
  'POST api/auth/forgot-password': { kind: 'public', guard: 'none', reason: 'answers identically whether or not the address has an account' },
  'POST api/auth/login': { kind: 'public', guard: 'none', reason: 'credential check' },
  'POST api/auth/logout': { kind: 'public', guard: 'none', reason: 'clears the caller\'s own cookie' },
  'POST api/auth/register': { kind: 'public', guard: 'registration setting', reason: 'first-user / invite-only registration' },
  'GET api/auth/registration-status': { kind: 'public', guard: 'none', reason: 'tells the login page whether registration is open' },
  'POST api/auth/reset-password': { kind: 'public', guard: 'one-time token', reason: 'token is the credential' },
  'GET api/health': { kind: 'public', guard: 'none', reason: 'liveness probe' },
}
