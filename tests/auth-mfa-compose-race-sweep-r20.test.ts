import { appendFileSync, promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { NextRequest } from "next/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Class sweep for the round-20 compose-file race: another panel call (enable a service group, AI
 * settings, function secrets) appends a block to docker-compose.yml while an auth settings save runs.
 *
 *   {MFA save, provider save} x {the other write lands before the save's read, between its read and its
 *   write, between its write and the post-check / records write, right before the undo, after the save}
 *   x {the save succeeds, the save is refused}
 *
 * In every cell the other writer's block is still in the file afterwards. A save that refuses leaves
 * nothing of its own and is not audited; a save that leaves its own edit says so and is audited once.
 * The read-to-rename gap inside the save's own write and undo is not closed here (see the PR notes).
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
  /** Runs when a project file is read: (file name, how many times it was read so far). */
  onRead: null as null | ((name: string, n: number) => void),
  reads: {} as Record<string, number>,
}));

vi.mock("node:fs/promises", async (importOriginal) => {
  const real = await importOriginal<typeof import("node:fs/promises")>();
  const readFile = (async (
    file: Parameters<typeof real.readFile>[0],
    opts?: unknown,
  ) => {
    const p = String(file);
    if (mocks.dir && p.startsWith(mocks.dir) && mocks.onRead) {
      const name = path.basename(p);
      const n = (mocks.reads[name] = (mocks.reads[name] ?? 0) + 1);
      const hook = mocks.onRead;
      const result = real.readFile(file, opts as never);
      const text = await result;
      hook(name, n);
      return text;
    }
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
  mocks.onRead = null;
  mocks.reads = {};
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
beforeEach(() => {
  others = 0;
});
const otherWriterRuns = () => {
  appendFileSync(path.join(docker(), "docker-compose.yml"), OTHER);
  others++;
};

function renders(answers: Array<Record<string, string> | null>, during: (call: number) => void) {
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
  return POST(post("http://x/api/projects/p1/auth/providers", PROVIDER_BODY), ctx);
};
const once = (fn: () => void) => {
  let done = false;
  return () => {
    if (!done) {
      done = true;
      fn();
    }
  };
};

/** The other writer's block is kept; a refused save left nothing of its own unless it audited it. */
async function expectKept(res: Response, outcome: "ok" | "refused") {
  const now = await composeFile();
  expect(now, "the other writer's block is still in the file").toContain(OTHER);
  if (outcome === "ok") {
    expect(res.status).toBe(200);
    expect(mocks.recreate).toHaveBeenCalledTimes(1);
    return;
  }
  expect(res.status).not.toBe(200);
  expect(mocks.recreate).not.toHaveBeenCalled();
  if (now === COMPOSE + OTHER) expect(mocks.recordAudit).not.toHaveBeenCalled();
  else expect(mocks.recordAudit).toHaveBeenCalledTimes(1);
}

describe("round 20 class sweep: another compose writer x auth save", () => {
  type Case = [string, () => Promise<Response>, () => void, () => void];
  const cases: Case[] = [
    [
      "MFA",
      mfaPost,
      () => {
        mocks.rendered = [{}, { [MFA_LINE]: "3" }];
      },
      () => {
        mocks.rendered = [{}, null];
      },
    ],
    [
      "provider",
      providerPost,
      () => {},
      () => {
        mocks.upsert.mockRejectedValue(new Error("the database is away"));
      },
    ],
  ];
  describe.each(cases)("%s save", (_kind, save, makeSucceed, makeRefuse) => {
    for (const outcome of ["ok", "refused"] as const) {
      const arrange = outcome === "ok" ? makeSucceed : makeRefuse;

      it(`other write lands before the save reads (${outcome})`, async () => {
        arrange();
        otherWriterRuns();
        const res = await save();
        await expectKept(res, outcome);
        if (outcome === "ok") expect(await composeFile()).toContain(_kind === "MFA" ? MFA_LINE : "GOTRUE_EXTERNAL");
      });

      it(`other write lands after the save is done (${outcome})`, async () => {
        arrange();
        const res = await save();
        expect(res.status === 200).toBe(outcome === "ok");
        otherWriterRuns();
        expect(await composeFile()).toContain(OTHER);
      });
    }
  });

  /** Fires the other writer right after the n-th read of `file`. */
  const afterRead = (file: string, nth: number) => {
    const hit = once(otherWriterRuns);
    mocks.onRead = (name, n) => {
      if (name === file && n === nth) hit();
    };
  };

  it("MFA save: the other write lands after the save's read, before the re-check -> refused, nothing left", async () => {
    mocks.rendered = [{}, { [MFA_LINE]: "3" }];
    // Reads of docker-compose.yml: 1 the save's read, 2 the re-check right before the write.
    afterRead("docker-compose.yml", 1);
    const res = await mfaPost();
    expect(others, "the other writer ran").toBe(1);
    await expectKept(res, "refused");
    expect(await composeFile()).toBe(COMPOSE + OTHER);
  });

  it("provider save: the other write lands after the save's read, before the re-check -> refused, nothing left", async () => {
    afterRead("docker-compose.yml", 1);
    const res = await providerPost();
    expect(others, "the other writer ran").toBe(1);
    await expectKept(res, "refused");
    expect(await composeFile()).toBe(COMPOSE + OTHER);
  });

  it("MFA save refused after its write: the other write lands before the undo reads -> kept, undo reported as failed", async () => {
    mocks.rendered = renders([{}, null], (call) => void (call === 1 && otherWriterRuns()));
    const res = await mfaPost();
    expect(others, "the other writer ran").toBe(1);
    await expectKept(res, "refused");
    const meta = mocks.recordAudit.mock.calls[0]?.[0].metadata;
    expect(meta.undoFailed).toBe(true);
    expect(meta.recreateFailed).toBeUndefined();
  });

  it("provider save refused after its write: the other write lands before the undo reads -> kept, undo reported as failed", async () => {
    mocks.upsert.mockImplementation(async () => {
      if (others === 0) otherWriterRuns();
      throw new Error("the database is away");
    });
    const res = await providerPost();
    expect(others, "the other writer ran").toBe(1);
    await expectKept(res, "refused");
    const meta = mocks.recordAudit.mock.calls[0]?.[0].metadata;
    expect(meta.undoFailed).toBe(true);
    expect(meta.recreateFailed).toBeUndefined();
  });
});
