import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Reviewer cases (round 19): pin every returned failure of the MFA save after its first write.
 *
 * Round 18 made a returned failure whose undo also failed carry `written`, so the route audits the
 * changed files. Only the `.env` merge site had a test: dropping `written` from the render 409, the
 * check-read 500, the post-check 409 or the records 500 kept every test green. One cell per site,
 * each with its control (the undo works: files as before, nothing audited).
 *
 * The first write is the compose file (the stock auth service has no MFA lines). The fault model:
 * `rename` onto docker-compose.yml fails from the Nth time on (N=1 is the undo's own write), `.env`
 * reads fail once after a rename onto `.env` landed (the merge's write), compose's rendered env comes from
 * a queue, and the record upsert can reject. Each test checks that its fault really fired.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  projectFindFirst: vi.fn(),
  upsert: vi.fn(),
  auditCreate: vi.fn(),
  recordAudit: vi.fn(),
  requirePerm: vi.fn(),
  recreate: vi.fn(),
  platformAccess: vi.fn(),
  dir: "",
  composeRenames: 0,
  envRenames: 0,
  failComposeRenameFrom: Infinity,
  /** The first `.env` read after the merge's write throws EMFILE (once). */
  failEnvReadsAfterWrite: false,
  /** Answers of `effectiveServiceEnv`, in call order; past the end it answers null. */
  rendered: [] as Array<Record<string, string> | null>,
  renderCalls: 0,
  injected: 0,
  envReadFaults: 0,
}));

vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs/promises")>();
  const readFile = (async (
    file: Parameters<typeof real.readFile>[0],
    opts?: unknown,
  ) => {
    const p = String(file);
    if (
      mocks.dir &&
      p.startsWith(mocks.dir) &&
      path.basename(p) === ".env" &&
      mocks.failEnvReadsAfterWrite &&
      mocks.envRenames > 0
    ) {
      // Once: the check read fails, the undo's own read works.
      mocks.failEnvReadsAfterWrite = false;
      mocks.envReadFaults++;
      mocks.injected++;
      throw Object.assign(
        new Error(`EMFILE: too many open files, open '${p}'`),
        { code: "EMFILE", errno: -24, syscall: "open", path: p },
      );
    }
    return real.readFile(file, opts as never);
  }) as typeof real.readFile;
  const rename = (async (
    from: Parameters<typeof real.rename>[0],
    to: Parameters<typeof real.rename>[1],
  ) => {
    const t = String(to);
    if (mocks.dir && t.startsWith(mocks.dir) && path.basename(t) === ".env")
      mocks.envRenames++;
    if (
      mocks.dir &&
      t.startsWith(mocks.dir) &&
      path.basename(t) === "docker-compose.yml"
    ) {
      const index = mocks.composeRenames++;
      if (index >= mocks.failComposeRenameFrom) {
        mocks.injected++;
        throw Object.assign(
          new Error(`EIO: i/o error, rename '${String(from)}' -> '${t}'`),
          { code: "EIO", errno: -5, syscall: "rename" },
        );
      }
    }
    return real.rename(from, to);
  }) as typeof real.rename;
  return { ...real, default: { ...real, readFile, rename }, readFile, rename };
});

vi.mock("@/lib/db", () => ({
  prisma: {
    project: {
      findUnique: mocks.projectFind,
      findFirst: mocks.projectFindFirst,
    },
    projectEnvVar: { upsert: mocks.upsert },
    auditLog: { create: mocks.auditCreate },
    $transaction: (ops: Promise<unknown>[]) => Promise.all(ops),
  },
}));
vi.mock("@/lib/access", () => ({
  requireProjectPermission: mocks.requirePerm,
  recordAudit: mocks.recordAudit,
}));
vi.mock("@/lib/api-tokens", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api-tokens")>()),
  requirePlatformAccess: mocks.platformAccess,
}));
vi.mock("@/lib/paths", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/paths")>()),
  getProjectsBasePath: () => mocks.dir,
}));
vi.mock("@/lib/compose-config", () => ({
  effectiveServiceEnv: async () => {
    const i = mocks.renderCalls++;
    return i < mocks.rendered.length ? mocks.rendered[i] : null;
  },
}));
vi.mock("@/lib/service-groups", () => ({
  recreateServices: mocks.recreate,
  projectIsUp: async () => true,
  runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(),
  ServiceGroupError: class ServiceGroupError extends Error {},
}));

const COMPOSE = `services:\n  db:\n    image: supabase/postgres\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`;
const ENV = "POSTGRES_PASSWORD=keepme\n";
const docker = () => path.join(mocks.dir, "acme", "docker");
const composeFile = () =>
  fsp.readFile(path.join(docker(), "docker-compose.yml"), "utf8");

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-r19-"));
  await fsp.mkdir(docker(), { recursive: true });
  await fsp.writeFile(path.join(docker(), "docker-compose.yml"), COMPOSE);
  await fsp.writeFile(path.join(docker(), ".env"), ENV, { mode: 0o600 });
  mocks.composeRenames = 0;
  mocks.envRenames = 0;
  mocks.failComposeRenameFrom = Infinity;
  mocks.failEnvReadsAfterWrite = false;
  mocks.rendered = [];
  mocks.renderCalls = 0;
  mocks.injected = 0;
  mocks.envReadFaults = 0;
  mocks.upsert.mockReset().mockResolvedValue(undefined);
  mocks.recreate.mockReset().mockResolvedValue(["auth"]);
  mocks.auditCreate.mockReset().mockResolvedValue(undefined);
  mocks.recordAudit.mockReset().mockResolvedValue(undefined);
  mocks.projectFind
    .mockReset()
    .mockResolvedValue({
      id: "p1",
      slug: "acme",
      status: "active",
      envVars: [],
    });
  mocks.projectFindFirst
    .mockReset()
    .mockResolvedValue({ id: "p1", slug: "acme" });
  mocks.requirePerm.mockReset().mockResolvedValue({
    project: { id: "p1", organizationId: "o1" },
    session: { user: { id: "u1", email: "dev@example.test" } },
  });
  mocks.platformAccess
    .mockReset()
    .mockResolvedValue({ userId: "u1", kind: "token", scope: "admin" });
});
afterEach(() => fsp.rm(mocks.dir, { recursive: true, force: true }));

const ctx = { params: Promise.resolve({ id: "p1" }) };
const post = (url: string, body: unknown) =>
  new NextRequest(url, { method: "POST", body: JSON.stringify(body) });
const MFA_BODY = { maxEnrolledFactors: 3 };

/** Each site's fault, set before the save. */
const SITES: Record<string, { status: number; arm: () => void }> = {
  // Compose answered before the write and not after it.
  "render 409": { status: 409, arm: () => void (mocks.rendered = [{}, null]) },
  // Compose cannot be asked; the panel's own check reads .env and that read fails.
  "check-read 500": {
    status: 500,
    arm: () => void (mocks.failEnvReadsAfterWrite = true),
  },
  // Compose renders a different cap than was saved.
  "post-check 409": {
    status: 409,
    arm: () =>
      void (mocks.rendered = [{}, { GOTRUE_MFA_MAX_ENROLLED_FACTORS: "7" }]),
  },
  // The record write fails.
  "records 500": {
    status: 500,
    arm: () =>
      void mocks.upsert.mockRejectedValue(new Error("record write failed")),
  },
};

/** The site's own fault fired (not an earlier one that would fail the save the same way). */
function siteFired(site: string) {
  if (site === "render 409" || site === "post-check 409")
    expect(mocks.renderCalls).toBe(2);
  if (site === "check-read 500")
    expect(mocks.envReadFaults, "the check read failed after the merge").toBe(
      1,
    );
  if (site === "records 500") expect(mocks.upsert).toHaveBeenCalled();
  expect(
    mocks.composeRenames,
    "the compose file was replaced first",
  ).toBeGreaterThanOrEqual(1);
}

describe("round 19: every returned MFA failure after the first write, undo failed -> written and audited", () => {
  for (const [site, { status, arm }] of Object.entries(SITES)) {
    it(`${site}: compose undo fails -> panel route audits the write once`, async () => {
      arm();
      mocks.failComposeRenameFrom = 1;
      const { POST } = await import("@/app/api/projects/[id]/auth/mfa/route");
      const res = await POST(
        post("http://x/api/projects/p1/auth/mfa", MFA_BODY),
        ctx,
      );
      siteFired(site);
      expect(
        mocks.composeRenames,
        "the undo tried to put compose back",
      ).toBeGreaterThanOrEqual(2);
      expect(res.status).toBe(status);
      expect(
        await composeFile(),
        "the undo failed, so the file changed",
      ).not.toBe(COMPOSE);
      expect(mocks.recreate).not.toHaveBeenCalled();
      expect(mocks.recordAudit).toHaveBeenCalledTimes(1);
      expect(mocks.recordAudit.mock.calls[0][0]).toMatchObject({
        action: "project.auth_mfa_write",
        targetId: "p1",
      });
    });

    it(`${site}: compose undo fails -> platform route audits the write once`, async () => {
      arm();
      mocks.failComposeRenameFrom = 1;
      const { POST } =
        await import("@/app/api/platform/projects/[id]/auth/mfa/route");
      const res = await POST(
        post("http://x/api/platform/projects/acme/auth/mfa", MFA_BODY),
        ctx,
      );
      siteFired(site);
      expect(res.status).toBe(status);
      expect(await composeFile()).not.toBe(COMPOSE);
      expect(mocks.auditCreate).toHaveBeenCalledTimes(1);
      expect(mocks.auditCreate.mock.calls[0][0].data).toMatchObject({
        action: "project.auth_mfa_write",
        targetId: "p1",
      });
    });

    it(`${site}: control, the undo works -> files as before, nothing audited`, async () => {
      arm();
      const { POST } = await import("@/app/api/projects/[id]/auth/mfa/route");
      const res = await POST(
        post("http://x/api/projects/p1/auth/mfa", MFA_BODY),
        ctx,
      );
      siteFired(site);
      expect(res.status).toBe(status);
      expect(await composeFile()).toBe(COMPOSE);
      expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(ENV);
      expect(mocks.recordAudit).not.toHaveBeenCalled();
    });
  }

  it("control: the same save with no fault returns 200 and recreates auth", async () => {
    mocks.rendered = [{}, { GOTRUE_MFA_MAX_ENROLLED_FACTORS: "3" }];
    const { POST } = await import("@/app/api/projects/[id]/auth/mfa/route");
    const res = await POST(
      post("http://x/api/projects/p1/auth/mfa", MFA_BODY),
      ctx,
    );
    expect(res.status).toBe(200);
    expect(mocks.recreate).toHaveBeenCalledTimes(1);
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1);
  });
});
