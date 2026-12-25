import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Compose is the source of truth for what auth runs. The panel's own reading of compose and `.env`
 * is only a fallback and a first check; after a save is written, `docker compose config` is asked,
 * and a result that differs from what was saved undoes the save before auth is recreated.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  upsert: vi.fn(),
  recreate: vi.fn(),
  effective: vi.fn(),
  dir: "",
}));

vi.mock("@/lib/db", () => ({
  prisma: { project: { findUnique: mocks.projectFind }, projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops) },
}));
vi.mock("@/lib/paths", async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }));
vi.mock("@/lib/service-groups", () => ({ recreateServices: mocks.recreate, projectIsUp: async () => true, runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(), ServiceGroupError: class ServiceGroupError extends Error {} }));
vi.mock("@/lib/compose-config", () => ({ effectiveServiceEnv: mocks.effective }));

import { parseComposeEnvFile } from "@/lib/auth-providers";
import { readMfa, saveMfa } from "@/lib/auth-provider-settings";

const E = "GOTRUE_MFA_TOTP_ENROLL_ENABLED";
const V = "GOTRUE_MFA_TOTP_VERIFY_ENABLED";
const M = "GOTRUE_MFA_MAX_ENROLLED_FACTORS";
const docker = () => path.join(mocks.dir, "acme", "docker");
const COMPOSE = `services:\n  auth:\n    image: supabase/gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n`;
const ENV = "POSTGRES_PASSWORD=keepme\n";

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-truth-"));
  await fsp.mkdir(docker(), { recursive: true });
  await fsp.writeFile(path.join(docker(), "docker-compose.yml"), COMPOSE);
  await fsp.writeFile(path.join(docker(), ".env"), ENV);
  mocks.projectFind.mockReset().mockResolvedValue({ slug: "acme", status: "active", envVars: [] });
  mocks.upsert.mockReset().mockResolvedValue(undefined);
  mocks.recreate.mockReset().mockResolvedValue(["auth"]);
  mocks.effective.mockReset().mockResolvedValue(null);
});
afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true });
});

describe("post-condition: what compose renders after the save", () => {
  it("a render that disagrees with the saved value undoes compose and .env, writes no record, recreates nothing", async () => {
    mocks.effective
      .mockResolvedValueOnce({}) // before: nothing set
      .mockResolvedValueOnce({ [E]: "false", [V]: "false", [M]: "10" }); // after: something else wins
    const r = await saveMfa("p1", { totpEnrollEnabled: true });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(409);
    expect(await fsp.readFile(path.join(docker(), "docker-compose.yml"), "utf8")).toBe(COMPOSE);
    expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(ENV);
    expect(mocks.upsert).not.toHaveBeenCalled();
    expect(mocks.recreate).not.toHaveBeenCalled();
  });

  it("a .env that did not exist is removed again on refusal", async () => {
    await fsp.rm(path.join(docker(), ".env"));
    mocks.effective.mockResolvedValueOnce({}).mockResolvedValueOnce({ [E]: "false", [V]: "false" });
    const r = await saveMfa("p1", { totpEnrollEnabled: true });
    expect(r.ok).toBe(false);
    await expect(fsp.access(path.join(docker(), ".env"))).rejects.toThrow();
  });

  it("a CRLF compose file is restored byte for byte", async () => {
    const crlf = COMPOSE.replace(/\n/g, "\r\n");
    await fsp.writeFile(path.join(docker(), "docker-compose.yml"), crlf);
    mocks.effective.mockResolvedValueOnce({}).mockResolvedValueOnce({ [E]: "false", [V]: "false" });
    expect((await saveMfa("p1", { totpEnrollEnabled: true })).ok).toBe(false);
    expect(await fsp.readFile(path.join(docker(), "docker-compose.yml"), "utf8")).toBe(crlf);
  });

  it("a successful save on a CRLF file keeps its line ends", async () => {
    await fsp.writeFile(path.join(docker(), "docker-compose.yml"), COMPOSE.replace(/\n/g, "\r\n"));
    mocks.effective
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({ [E]: "true", [V]: "true", [M]: "10" });
    const r = await saveMfa("p1", { totpEnrollEnabled: true });
    expect(r.ok).toBe(true);
    const text = await fsp.readFile(path.join(docker(), "docker-compose.yml"), "utf8");
    expect(text.replace(/\r\n/g, "")).not.toMatch(/\n/);
    expect(text).toContain(`${E}:`);
  });

  it("a render that agrees lets the save through and records it", async () => {
    mocks.effective
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({ [E]: "true", [V]: "true", [M]: "10" });
    const r = await saveMfa("p1", { totpEnrollEnabled: true });
    expect(r.ok).toBe(true);
    expect(mocks.recreate).toHaveBeenCalledTimes(1);
    expect(mocks.upsert).toHaveBeenCalled();
  });

  it("a render that leaves enrol on with verify off is refused even if the keys match", async () => {
    mocks.effective
      .mockResolvedValueOnce({})
      .mockResolvedValueOnce({ [E]: "true", [V]: "false", [M]: "10" });
    const r = await saveMfa("p1", { totpEnrollEnabled: true, totpVerifyEnabled: true });
    expect(r.ok).toBe(false);
    expect(mocks.recreate).not.toHaveBeenCalled();
  });

  it("compose's picture, not the panel's, decides validation before the write", async () => {
    // The panel reads nothing special; compose says verify is off. Enrolling must be refused up front.
    mocks.effective.mockResolvedValue({ [E]: "false", [V]: "false" });
    const r = await saveMfa("p1", { totpEnrollEnabled: true });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(400);
    expect(await fsp.readFile(path.join(docker(), "docker-compose.yml"), "utf8")).toBe(COMPOSE);
  });

  it("readMfa shows what compose renders", async () => {
    mocks.effective.mockResolvedValue({ [E]: "true", [V]: "true", [M]: "4" });
    expect(await readMfa("p1")).toMatchObject({ totpEnrollEnabled: true, totpVerifyEnabled: true, maxEnrolledFactors: 4 });
  });

  it("when compose cannot be asked, the panel's own reading is used", async () => {
    mocks.effective.mockResolvedValue(null);
    expect(await readMfa("p1")).toMatchObject({ totpEnrollEnabled: true, totpVerifyEnabled: true, maxEnrolledFactors: 10 });
  });
});

describe("parseComposeEnvFile reads .env like compose", () => {
  it.each([
    ["A=1", { A: "1" }],
    ["A=1 # c", { A: "1" }],
    ['A="x y" # c', { A: "x y" }],
    ["A='x # y'", { A: "x # y" }],
    ["A=x#y", { A: "x#y" }],
    ["export A=1", { A: "1" }],
    ["A=1\r\nB=2\r\n", { A: "1", B: "2" }],
    ["O=false\nA=${O}", { O: "false", A: "false" }],
    ["A=${N:-d}", { A: "d" }],
    ['A="${N:-d} z"', { A: "d z" }],
    ["# A=1\n  \nB=2", { B: "2" }],
    ["A=", { A: "" }],
  ])("%j", (text, want) => {
    expect(parseComposeEnvFile(text)).toEqual(want);
  });
  it("interpolates against the base environment first", () => {
    expect(parseComposeEnvFile("A=${FROM_PANEL}", { FROM_PANEL: "p" })).toEqual({ A: "p" });
  });
});
