import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * A save recreates auth, so it only runs on an active project, inside the project's lifecycle slot
 * (never during a delete), and a refused save puts back only the .env keys it wrote.
 * The first block uses the real service-groups module (compose mocked at the process boundary) to
 * prove that holding the slot while recreating auth does not queue the save behind itself.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  upsert: vi.fn(),
  calls: [] as string[],
  effective: vi.fn(),
  dir: "",
}));

vi.mock("@/lib/db", () => ({
  prisma: { project: { findUnique: mocks.projectFind }, projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops) },
}));
vi.mock("@/lib/paths", async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }));
vi.mock("@/lib/compose-env", () => ({ composeEnv: async () => ({}) }));
vi.mock("@/lib/compose-config", () => ({ effectiveServiceEnv: mocks.effective }));
vi.mock("node:child_process", async () => {
  const exec = ((_c: string, _o: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error("promisified exec only"));
  }) as unknown as typeof import("node:child_process").exec;
  (exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (cmd: string) => {
    const args = cmd.replace(/^docker compose /, "");
    mocks.calls.push(args);
    if (args.startsWith("config")) return { stdout: "db\nauth\nrest\n", stderr: "" };
    if (args.startsWith("ps ")) return { stdout: "db\nauth\nrest\n", stderr: "" };
    return { stdout: "", stderr: "" };
  };
  return { exec };
});

import { saveMfa, saveProvider } from "@/lib/auth-provider-settings";
import { runExclusiveChange } from "@/lib/service-groups";

const E = "GOTRUE_MFA_TOTP_ENROLL_ENABLED";
const V = "GOTRUE_MFA_TOTP_VERIFY_ENABLED";
const M = "GOTRUE_MFA_MAX_ENROLLED_FACTORS";
const docker = () => path.join(mocks.dir, "acme", "docker");
const COMPOSE = `services:\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`;
const ENV = "POSTGRES_PASSWORD=keepme\nJWT_SECRET=old\n";
const RENDER = { [E]: "true", [V]: "true", [M]: "3" };
const API = [{ key: "API_EXTERNAL_URL", value: "https://api.example.test" }];

const upCalls = () => mocks.calls.filter((c) => c.startsWith("up "));

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-life-"));
  await fsp.mkdir(docker(), { recursive: true });
  await fsp.writeFile(path.join(docker(), "docker-compose.yml"), COMPOSE);
  await fsp.writeFile(path.join(docker(), ".env"), ENV);
  mocks.calls.length = 0;
  mocks.upsert.mockReset().mockResolvedValue(undefined);
  mocks.effective.mockReset().mockResolvedValue(RENDER);
  mocks.projectFind.mockReset().mockImplementation(async () => ({ slug: "acme", status: "active", envVars: API }));
});

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true });
});

describe("lifecycle state x save", () => {
  it("an active project saves and recreates auth exactly once, without deadlocking on its own slot", async () => {
    const r = await saveMfa("p1", { maxEnrolledFactors: 3 });
    expect(r.ok).toBe(true);
    expect(upCalls()).toEqual(["up -d --no-deps auth"]);
  });

  it("an active project's provider save recreates auth without deadlocking", async () => {
    const r = await saveProvider("p1", { provider: "github", enabled: false });
    expect(r.ok).toBe(true);
    expect(upCalls()).toEqual(["up -d --no-deps auth"]);
  });

  for (const status of ["paused", "stopped", "", undefined, "deleting"]) {
    it(`status ${JSON.stringify(status)}: MFA save refused with 409, nothing written or started`, async () => {
      mocks.projectFind.mockImplementation(async () => ({ slug: "acme", status, envVars: API }));
      const r = await saveMfa("p1", { maxEnrolledFactors: 3 });
      expect(r).toMatchObject({ ok: false, status: 409 });
      expect(upCalls()).toEqual([]);
      expect(await fsp.readFile(path.join(docker(), "docker-compose.yml"), "utf8")).toBe(COMPOSE);
      expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(ENV);
      expect(mocks.upsert).not.toHaveBeenCalled();
    });

    it(`status ${JSON.stringify(status)}: provider save refused with 409, nothing written or started`, async () => {
      mocks.projectFind.mockImplementation(async () => ({ slug: "acme", status, envVars: API }));
      const r = await saveProvider("p1", { provider: "github", enabled: false });
      expect(r).toMatchObject({ ok: false, status: 409 });
      expect(upCalls()).toEqual([]);
      expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(ENV);
      expect(mocks.upsert).not.toHaveBeenCalled();
    });
  }

  it("a pause queued ahead of the save wins: the save re-reads the status inside the slot and is refused", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let status = "active";
    mocks.projectFind.mockImplementation(async () => ({ slug: "acme", status, envVars: API }));
    const pause = runExclusiveChange(docker(), async () => {
      await gate;
      status = "paused";
    });
    const save = saveMfa("p1", { maxEnrolledFactors: 3 });
    await new Promise((r) => setTimeout(r, 20));
    release();
    await pause;
    expect(await save).toMatchObject({ ok: false, status: 409 });
    expect(upCalls()).toEqual([]);
    expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(ENV);
  });

  it("a delete holding the project refuses the save with 409 and nothing is written", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const del = runExclusiveChange(docker(), () => gate, { hold: true });
    const mfa = await saveMfa("p1", { maxEnrolledFactors: 3 });
    const provider = await saveProvider("p1", { provider: "github", enabled: false });
    release();
    await del;
    expect(mfa).toMatchObject({ ok: false, status: 409 });
    expect(provider).toMatchObject({ ok: false, status: 409 });
    expect(upCalls()).toEqual([]);
    expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(ENV);
  });
});

describe("a refused save puts back only the keys it wrote", () => {
  it("a key rotation written to .env while the save ran survives the undo", async () => {
    const envPath = path.join(docker(), ".env");
    mocks.effective.mockReset();
    mocks.effective.mockResolvedValueOnce({}).mockImplementationOnce(async () => {
      // Someone rotates a secret between this save's write and its post-check.
      await fsp.appendFile(envPath, "ANON_KEY=rotated\n");
      return { [E]: "false", [V]: "false", [M]: "10" }; // mismatch -> undo
    });
    const r = await saveMfa("p1", { maxEnrolledFactors: 3 });
    expect(r).toMatchObject({ ok: false, status: 409 });
    const text = await fsp.readFile(envPath, "utf8");
    expect(text).toContain("ANON_KEY=rotated");
    expect(text).toContain("POSTGRES_PASSWORD=keepme");
    expect(text).not.toContain(`${M}=3`);
    expect(upCalls()).toEqual([]);
  });

  it("an untouched .env is restored byte for byte", async () => {
    mocks.effective.mockReset();
    mocks.effective.mockResolvedValueOnce({}).mockResolvedValueOnce({ [E]: "false", [V]: "false", [M]: "10" });
    expect(await saveMfa("p1", { maxEnrolledFactors: 3 })).toMatchObject({ ok: false });
    expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(ENV);
  });

  it("a pre-existing value of a key this save wrote is put back, not deleted", async () => {
    const envPath = path.join(docker(), ".env");
    await fsp.writeFile(envPath, `${ENV}${M}=7\n`);
    mocks.effective.mockReset();
    mocks.effective.mockResolvedValueOnce({ [E]: "true", [V]: "true", [M]: "7" }).mockImplementationOnce(async () => {
      await fsp.appendFile(envPath, "ANON_KEY=rotated\n");
      return { [E]: "true", [V]: "true", [M]: "10" };
    });
    expect(await saveMfa("p1", { maxEnrolledFactors: 3 })).toMatchObject({ ok: false });
    const text = await fsp.readFile(envPath, "utf8");
    expect(text).toContain(`${M}=7`);
    expect(text).toContain("ANON_KEY=rotated");
  });
});
