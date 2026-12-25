import { appendFileSync, promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Pre-merge review cases (round 20): another panel call changes docker-compose.yml while an auth
 * settings save is running.
 *
 * The auth saves serialise only against each other. Enabling a service group, saving AI settings and
 * saving function secrets also rewrite the project's docker-compose.yml, outside that slot. Rounds 9
 * and 12 closed this class for `.env` (the undo puts back only this save's keys, so a concurrent key
 * rotation survives). The compose file still has both holes:
 *
 * A. The MFA save reads the compose file, asks `docker compose config` (seconds), then writes the file
 *    it derived from the old read: a block another call added in between is gone, and the save
 *    answers 200.
 * B. A save that is refused after its compose write puts the whole old file back: a block another call
 *    added during the post-check (MFA) or the records write (provider) is gone, and the save answers
 *    "nothing was changed".
 *
 * What these cases pin: the other writer's text is still in the file afterwards. The save may refuse
 * (nothing of its own left behind, nothing audited), or leave its own edit and say so (`written`, one
 * audit entry). Each case checks that its own writer really ran, and has a control without one.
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
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-r20-"));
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
  mocks.projectFind.mockReset().mockResolvedValue({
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
const MFA_LINE = "GOTRUE_MFA_MAX_ENROLLED_FACTORS";
const PROVIDER_BODY = {
  provider: "github",
  enabled: true,
  clientId: "cid-r20",
  secret: "sec-r20",
};
/** What another panel call (enable a service group, AI settings, function secrets) adds meanwhile. */
const OTHER =
  "  storage:\n    image: supabase/storage-api\n    env_file:\n      - .env.functions\n";

let others = 0;
const otherWriterRuns = () => {
  appendFileSync(path.join(docker(), "docker-compose.yml"), OTHER);
  others++;
};

/** Answers of `docker compose config` in call order; `during(call)` runs while compose is asked. */
function renders(
  answers: Array<Record<string, string> | null>,
  during: (call: number) => void,
) {
  return new Proxy(answers, {
    get(target, key, receiver) {
      if (typeof key === "string" && /^\d+$/.test(key)) during(Number(key));
      return Reflect.get(target, key, receiver);
    },
  });
}

const mfaPost = async () => {
  const { POST } = await import("@/app/api/projects/[id]/auth/mfa/route");
  return POST(post("http://x/api/projects/p1/auth/mfa", MFA_BODY), ctx);
};
const providerPost = async () => {
  mocks.projectFind.mockResolvedValue({
    id: "p1",
    slug: "acme",
    status: "active",
    envVars: [{ key: "API_EXTERNAL_URL", value: "https://api.example.test" }],
  });
  const { POST } = await import("@/app/api/projects/[id]/auth/providers/route");
  return POST(
    post("http://x/api/projects/p1/auth/providers", PROVIDER_BODY),
    ctx,
  );
};

/** After a save that did not succeed: the other writer's text is there, and the answer fits the file. */
async function expectRefusedAndKept(status: number) {
  expect(status).not.toBe(200);
  expect(mocks.recreate).not.toHaveBeenCalled();
  const now = await composeFile();
  expect(now, "the other writer's block is still in the file").toContain(OTHER);
  if (now === COMPOSE + OTHER) {
    expect(mocks.recordAudit).not.toHaveBeenCalled();
  } else {
    // The save's own edit is still in the file: that is a write, and it is audited.
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1);
  }
}

beforeEach(() => {
  others = 0;
});

describe("round 20: another writer changes docker-compose.yml during an auth settings save", () => {
  it("MFA save, the other write lands between the save's read and its write -> it is not lost", async () => {
    mocks.rendered = renders(
      [{}, { [MFA_LINE]: "3" }],
      (call) => void (call === 0 && otherWriterRuns()),
    );
    const res = await mfaPost();
    expect(others, "the other writer ran").toBe(1);
    const now = await composeFile();
    expect(now, "the other writer's block is still in the file").toContain(
      OTHER,
    );
    if (res.status === 200) {
      expect(now).toContain(MFA_LINE);
      expect(mocks.recreate).toHaveBeenCalledTimes(1);
    } else {
      await expectRefusedAndKept(res.status);
    }
  });

  it("MFA save refused by the post-check, the other write lands during that check -> the undo keeps it", async () => {
    mocks.rendered = renders(
      [{}, null],
      (call) => void (call === 1 && otherWriterRuns()),
    );
    const res = await mfaPost();
    expect(others, "the other writer ran").toBe(1);
    await expectRefusedAndKept(res.status);
  });

  it("provider save whose records write fails, the other write lands during it -> the undo keeps it", async () => {
    mocks.upsert.mockImplementation(async () => {
      if (others === 0) otherWriterRuns();
      throw new Error("the database is away");
    });
    const res = await providerPost();
    expect(others, "the other writer ran").toBe(1);
    await expectRefusedAndKept(res.status);
  });

  it("control: MFA save with no other writer -> 200, the line is added, auth recreated", async () => {
    mocks.rendered = [{}, { [MFA_LINE]: "3" }];
    const res = await mfaPost();
    expect(res.status).toBe(200);
    expect(await composeFile()).toContain(MFA_LINE);
    expect(mocks.recreate).toHaveBeenCalledTimes(1);
  });

  it("control: MFA save refused by the post-check, no other writer -> files as before, nothing audited", async () => {
    mocks.rendered = [{}, null];
    const res = await mfaPost();
    expect(res.status).toBe(409);
    expect(await composeFile()).toBe(COMPOSE);
    expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(ENV);
    expect(mocks.recordAudit).not.toHaveBeenCalled();
    expect(mocks.recreate).not.toHaveBeenCalled();
  });

  it("control: provider save whose records write fails, no other writer -> files as before, nothing audited", async () => {
    mocks.upsert.mockRejectedValue(new Error("the database is away"));
    const res = await providerPost();
    expect(res.status).toBe(500);
    expect(await composeFile()).toBe(COMPOSE);
    expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(ENV);
    expect(mocks.recordAudit).not.toHaveBeenCalled();
    expect(mocks.recreate).not.toHaveBeenCalled();
  });
});

/**
 * The audit entry for a write says what happened. A save that was refused and whose undo failed never
 * tried to recreate auth, so its entry must not carry `recreateFailed: true`: an operator reading the
 * log would take the settings as stored and only a redeploy as missing.
 */
describe("round 20: the audit entry of an undo-failed save does not claim a failed recreate", () => {
  const platformPost = async (kind: "mfa" | "providers", body: unknown) => {
    const route =
      kind === "mfa"
        ? await import("@/app/api/platform/projects/[id]/auth/mfa/route")
        : await import("@/app/api/platform/projects/[id]/auth/providers/route");
    return route.POST(
      post(`http://x/api/platform/projects/acme/auth/${kind}`, body),
      ctx,
    );
  };
  const undoFails = () => void (mocks.failComposeRenameFrom = 1);
  const recordsFail = () =>
    void mocks.upsert.mockRejectedValue(new Error("the database is away"));
  const withApiUrl = () =>
    void mocks.projectFind.mockResolvedValue({
      id: "p1",
      slug: "acme",
      status: "active",
      envVars: [{ key: "API_EXTERNAL_URL", value: "https://api.example.test" }],
    });
  const notARecreateFailure = (metadata: unknown) => {
    expect(mocks.recreate, "no recreate was tried").not.toHaveBeenCalled();
    expect(
      (metadata as Record<string, unknown>).recreateFailed,
      "the entry says the recreate failed",
    ).not.toBe(true);
  };

  it("panel MFA route", async () => {
    mocks.rendered = [{}, null];
    undoFails();
    const res = await mfaPost();
    expect(res.status).toBe(409);
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1);
    notARecreateFailure(mocks.recordAudit.mock.calls[0][0].metadata);
  });

  it("platform MFA route", async () => {
    mocks.rendered = [{}, null];
    undoFails();
    const res = await platformPost("mfa", MFA_BODY);
    expect(res.status).toBe(409);
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1);
    notARecreateFailure(mocks.auditCreate.mock.calls[0][0].data.metadata);
  });

  it("panel providers route", async () => {
    recordsFail();
    undoFails();
    const res = await providerPost();
    expect(res.status).toBe(500);
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1);
    notARecreateFailure(mocks.recordAudit.mock.calls[0][0].metadata);
  });

  it("platform providers route", async () => {
    withApiUrl();
    recordsFail();
    undoFails();
    const res = await platformPost("providers", PROVIDER_BODY);
    expect(res.status).toBe(500);
    expect(mocks.auditCreate).toHaveBeenCalledTimes(1);
    notARecreateFailure(mocks.auditCreate.mock.calls[0][0].data.metadata);
  });

  it("control: the recreate itself fails -> 502 and the entry says so", async () => {
    mocks.rendered = [{}, { [MFA_LINE]: "3" }];
    mocks.recreate.mockRejectedValue(new Error("compose is away"));
    const res = await mfaPost();
    expect(res.status).toBe(502);
    expect(mocks.recreate).toHaveBeenCalledTimes(1);
    expect(mocks.recordAudit).toHaveBeenCalledTimes(1);
    expect(mocks.recordAudit.mock.calls[0][0].metadata).toMatchObject({
      recreateFailed: true,
    });
  });
});
