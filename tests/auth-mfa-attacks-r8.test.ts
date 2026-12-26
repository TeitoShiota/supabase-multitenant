import { execFileSync } from "node:child_process";
import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Reviewer attack cases, round 8: a save changes settings it was not sent.
 *
 * The re-point keeps the old line as the innermost fallback, `${GOTRUE_MFA_X:-<old>}`, and a missing
 * line is added as `${GOTRUE_MFA_X:-${MFA_X:-<default>}}`. Both make a `.env` value auth never ran
 * (a stale panel value under a hard-coded line, a legacy `MFA_PHONE_*` under the stock commented-out
 * phone lines) decide what auth runs after ANY save. The post-check compares only the keys that were
 * sent, and its enrol-needs-verify guard only fires when enrolment itself changed, so the save returns
 * 200 while auth now runs a different verify / cap / phone setting, including enrol on + verify off
 * and phone MFA switched on. Checked live with a bundled c109424 `auth-provider-settings.ts` and
 * `docker compose config --format json auth` (v5.8.1).
 *
 * The rule these tests hold the save to: what compose renders for the settings that were NOT sent
 * (phone included, a key with no line counting as GoTrue's default) is the same before and after the
 * save, and auth never ends up with enrol on and verify off. A refusal (status >= 400, files
 * byte-identical, no record, no recreate) is also accepted. The render is taken from real
 * `docker compose config`, so these run only where docker is available.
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
vi.mock("@/lib/compose-config", async (importOriginal) => {
  const real = await importOriginal<typeof import("@/lib/compose-config")>();
  mocks.effective.mockImplementation(real.effectiveServiceEnv);
  return { effectiveServiceEnv: mocks.effective };
});

import { effectiveServiceEnv } from "@/lib/compose-config";
import { readMfa, saveMfa } from "@/lib/auth-provider-settings";

const hasDocker = (() => {
  try {
    execFileSync("docker", ["compose", "version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

const E = "GOTRUE_MFA_TOTP_ENROLL_ENABLED";
const V = "GOTRUE_MFA_TOTP_VERIFY_ENABLED";
const M = "GOTRUE_MFA_MAX_ENROLLED_FACTORS";
const PE = "GOTRUE_MFA_PHONE_ENROLL_ENABLED";
const PV = "GOTRUE_MFA_PHONE_VERIFY_ENABLED";
// GoTrue v2.200.0 when the variable is not set at all.
const GOTRUE_DEFAULT: Record<string, string> = { [E]: "true", [V]: "true", [M]: "10", [PE]: "false", [PV]: "false" };
const SETTING_KEY: Record<string, string> = { totpEnrollEnabled: E, totpVerifyEnabled: V, maxEnrolledFactors: M };

const docker = () => path.join(mocks.dir, "acme", "docker");
const read = (f: string) => fsp.readFile(path.join(docker(), f), "utf8");
const MAP = `services:\n  auth:\n    image: supabase/gotrue:v2.200.0\n    environment:\n      GOTRUE_SITE_URL: http://x\n`;
const LIST = `services:\n  auth:\n    image: supabase/gotrue:v2.200.0\n    environment:\n      - GOTRUE_SITE_URL=http://x\n`;

/** The five managed values auth gets, as compose renders them; an unset key is GoTrue's default. */
async function runs(): Promise<Record<string, string>> {
  const asked = await effectiveServiceEnv(docker(), "auth");
  // null = compose was not asked (or could not render): every answer below would be the panel's own fallback.
  expect(asked, "docker compose config must answer, or this test checks nothing").not.toBeNull();
  const env = asked ?? {};
  const norm = (k: string, v: string | undefined) => {
    if (v === undefined || v === "") return GOTRUE_DEFAULT[k];
    if (k === M) return String(Number(v));
    return ["1", "t", "T", "TRUE", "true", "True"].includes(v) ? "true" : "false";
  };
  return Object.fromEntries(Object.keys(GOTRUE_DEFAULT).map((k) => [k, norm(k, env[k])]));
}

async function attack(compose: string, env: string, body: Record<string, unknown>) {
  await fsp.writeFile(path.join(docker(), "docker-compose.yml"), compose);
  await fsp.writeFile(path.join(docker(), ".env"), env);
  const before = await runs();
  const r = await saveMfa("p1", body);
  if (!r.ok) {
    expect(r.status).toBeGreaterThanOrEqual(400);
    expect(await read("docker-compose.yml")).toBe(compose);
    expect(await read(".env")).toBe(env);
    expect(mocks.upsert).not.toHaveBeenCalled();
    expect(mocks.recreate).not.toHaveBeenCalled();
    return;
  }
  const after = await runs();
  const sent = Object.keys(body).map((k) => SETTING_KEY[k]);
  for (const k of Object.keys(GOTRUE_DEFAULT)) {
    if (sent.includes(k)) continue;
    expect(after[k], `${k} was not sent but auth now runs ${after[k]} instead of ${before[k]}`).toBe(before[k]);
  }
  expect(
    after[E] === "true" && after[V] === "false",
    "save returned 200 and auth now runs TOTP enrolment on with verification off",
  ).toBe(false);
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-attack-r8-"));
  await fsp.mkdir(docker(), { recursive: true });
  mocks.projectFind.mockReset().mockResolvedValue({ slug: "acme", status: "active", envVars: [] });
  mocks.upsert.mockReset().mockResolvedValue(undefined);
  mocks.recreate.mockReset().mockResolvedValue(["auth"]);
});

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true });
});

describe.skipIf(!hasDocker || process.env.SMT_VERIFY_COMPOSE_CONFIG === "0")(
  "round 8: a save leaves the settings it was not sent as auth ran them",
  () => {
    it("a stale panel verify=false under a legacy-variable verify line is not activated by a cap save (live: enrol on, verify off)", async () => {
      await attack(MAP + `      ${E}: "true"\n      ${V}: \${MFA_TOTP_VERIFY_ENABLED:-true}\n`, `${V}=false\n`, {
        maxEnrolledFactors: 3,
      });
    });

    it("the same in a list-form environment (live: enrol on, verify off)", async () => {
      await attack(LIST + `      - ${E}=true\n      - ${V}=true\n`, `${V}=false\n`, { maxEnrolledFactors: 3 });
    });

    it("a stale panel verify=false with no verify line is not activated by a cap save", async () => {
      await attack(MAP + `      ${E}: "true"\n`, `${V}=false\n`, { maxEnrolledFactors: 3 });
    });

    it("a stale panel enrol=true under a hard-coded verify off is not activated by a cap save", async () => {
      await attack(MAP + `      ${E}: \${MFA_TOTP_ENROLL_ENABLED:-false}\n      ${V}: "false"\n`, `${E}=true\n`, {
        maxEnrolledFactors: 3,
      });
    });

    it("legacy MFA_PHONE_* values under the stock commented-out phone lines do not switch phone MFA on (live: phone on)", async () => {
      await attack(
        MAP +
          `      ${E}: \${MFA_TOTP_ENROLL_ENABLED:-false}\n      # ${PE}: \${MFA_PHONE_ENROLL_ENABLED}\n      # ${PV}: \${MFA_PHONE_VERIFY_ENABLED}\n`,
        `MFA_PHONE_ENROLL_ENABLED=true\nMFA_PHONE_VERIFY_ENABLED=true\n`,
        { totpEnrollEnabled: false },
      );
    });

    it("legacy MFA_PHONE_* values with no phone lines at all do not switch phone MFA on (live: phone on)", async () => {
      await attack(MAP + `      ${E}: \${MFA_TOTP_ENROLL_ENABLED:-false}\n`, `MFA_PHONE_ENROLL_ENABLED=true\nMFA_PHONE_VERIFY_ENABLED=true\n`, {
        maxEnrolledFactors: 3,
      });
    });

    it("a hard-coded phone off is not overridden by a stale GOTRUE_MFA_PHONE_* in .env (live: phone on)", async () => {
      await attack(MAP + `      ${PE}: "false"\n      ${PV}: "false"\n`, `${PE}=true\n${PV}=true\n`, { maxEnrolledFactors: 3 });
    });

    it("a hard-coded cap is not replaced by a stale panel cap on an enrol save (live: 5 -> 1)", async () => {
      await attack(MAP + `      ${M}: 5\n`, `${M}=1\n`, { totpEnrollEnabled: false });
    });

    it("a legacy MFA_MAX_ENROLLED_FACTORS auth never read is not activated on an enrol save", async () => {
      await attack(MAP + `      ${E}: \${MFA_TOTP_ENROLL_ENABLED:-false}\n`, `MFA_MAX_ENROLLED_FACTORS=1\n`, { totpEnrollEnabled: false });
    });

    it("control: a stock project with nothing dormant saves and keeps the rest", async () => {
      const compose = MAP + `      ${E}: \${MFA_TOTP_ENROLL_ENABLED:-false}\n`;
      await fsp.writeFile(path.join(docker(), "docker-compose.yml"), compose);
      await fsp.writeFile(path.join(docker(), ".env"), "POSTGRES_PASSWORD=throwaway\n");
      const r = await saveMfa("p1", { maxEnrolledFactors: 3 });
      expect(r.ok).toBe(true);
      expect(await runs()).toEqual({ [E]: "false", [V]: "true", [M]: "3", [PE]: "false", [PV]: "false" });
    });

    it("readMfa shows phone MFA as auth runs it, not a dormant legacy value", async () => {
      await fsp.writeFile(
        path.join(docker(), "docker-compose.yml"),
        MAP + `      # ${PE}: \${MFA_PHONE_ENROLL_ENABLED}\n      # ${PV}: \${MFA_PHONE_VERIFY_ENABLED}\n`,
      );
      await fsp.writeFile(path.join(docker(), ".env"), `MFA_PHONE_ENROLL_ENABLED=true\nMFA_PHONE_VERIFY_ENABLED=true\n`);
      expect((await runs())[PE]).toBe("false");
      expect((await readMfa("p1"))?.phoneEnabled).toBe(false);
    });

    it("readMfa shows the cap auth runs when the line is hard-coded and a stale value sits in .env", async () => {
      await fsp.writeFile(path.join(docker(), "docker-compose.yml"), MAP + `      ${M}: 5\n`);
      await fsp.writeFile(path.join(docker(), ".env"), `${M}=1\n`);
      expect((await readMfa("p1"))?.maxEnrolledFactors).toBe(5);
    });
  },
);

describe("round 8: the fallback is only for when compose cannot be asked at all", () => {
  it("compose answered before the write and fails after it: the save is undone, not passed on the panel's own reading", async () => {
    const compose = MAP + `      ${E}: \${MFA_TOTP_ENROLL_ENABLED:-false}\n`;
    const env = "POSTGRES_PASSWORD=throwaway\n";
    await fsp.writeFile(path.join(docker(), "docker-compose.yml"), compose);
    await fsp.writeFile(path.join(docker(), ".env"), env);
    mocks.effective.mockResolvedValueOnce({ [E]: "false" }).mockResolvedValueOnce(null);
    const r = await saveMfa("p1", { maxEnrolledFactors: 3 });
    expect(r.ok, "compose stopped rendering the file the panel just wrote, and the save went through").toBe(false);
    expect(await read("docker-compose.yml")).toBe(compose);
    expect(await read(".env")).toBe(env);
    expect(mocks.upsert).not.toHaveBeenCalled();
    expect(mocks.recreate).not.toHaveBeenCalled();
  });
});
