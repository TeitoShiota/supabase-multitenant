import { execFileSync } from "node:child_process";
import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Reviewer attack cases, round 9.
 *
 * Class 1: the post-check compares VIEWS, and the view turns any value GoTrue cannot parse into the
 * default. A dormant legacy `.env` value that the added/re-pointed line now reads (`MFA_PHONE_ENROLL_ENABLED=on`,
 * `MFA_TOTP_VERIFY_ENABLED=yes`, `"true "`, a cap of `" 3"`) reads as "unchanged" to the post-check,
 * the save returns 200, and compose now hands auth that value. GoTrue v2.200.0 refuses to boot on every
 * one of them (`Failed to load configuration ... converting 'on' to type bool`; checked live with
 * `docker run supabase/gotrue:v2.200.0`). One MFA save takes the tenant's auth down. A value the panel
 * cannot represent that auth already runs (`inf`, `NaN` as the cap) is shown as the default 10.
 *
 * The rule: after a save that returns 200, every managed key renders either nothing or a value GoTrue
 * parses AND the panel can show (bool: strconv.ParseBool forms; cap: a finite decimal number), and an
 * unsent key renders what it rendered before (unset = GoTrue's default). Otherwise refuse (status >= 400,
 * files byte-identical, no record, no recreate). Real `docker compose config` decides the render.
 *
 * Class 2: the save recreates auth whatever the project's lifecycle state. `recreateServices` is
 * `up -d --no-deps auth`, which STARTS a stopped container: live, after `docker compose stop` (what
 * pauseProject runs) an MFA save leaves auth running with the db stopped. A paused project's resume is
 * `docker compose start`, which does not apply new env, so a save that only writes files would be a
 * 200 that auth never runs. And during a delete (ail/main: `runExclusiveChange(..., { hold: true })`)
 * the save writes into the folder being removed and starts an orphan auth container.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  upsert: vi.fn(),
  recreate: vi.fn(),
  unlessDeleting: vi.fn(),
  dir: "",
}));

vi.mock("@/lib/db", () => ({
  prisma: { project: { findUnique: mocks.projectFind }, projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops) },
}));
vi.mock("@/lib/paths", async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }));
vi.mock("@/lib/service-groups", () => ({
  recreateServices: mocks.recreate,
  projectIsUp: async () => true,
  runUnlessDeleting: mocks.unlessDeleting,
  runExclusiveChange: mocks.unlessDeleting,
  ServiceGroupError: class ServiceGroupError extends Error {},
}));

import { effectiveServiceEnv } from "@/lib/compose-config";
import { saveMfa, saveProvider } from "@/lib/auth-provider-settings";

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
const GOTRUE_DEFAULT: Record<string, string> = { [E]: "true", [V]: "true", [M]: "10", [PE]: "false", [PV]: "false" };
const SETTING_KEY: Record<string, string> = { totpEnrollEnabled: E, totpVerifyEnabled: V, maxEnrolledFactors: M };
const TRUE = ["1", "t", "T", "TRUE", "true", "True"];
const FALSE = ["0", "f", "F", "FALSE", "false", "False"];

const docker = () => path.join(mocks.dir, "acme", "docker");
const read = (f: string) => fsp.readFile(path.join(docker(), f), "utf8");
const MAP = `services:\n  auth:\n    image: supabase/gotrue:v2.200.0\n    environment:\n      GOTRUE_SITE_URL: http://x\n`;
const STOCK_PHONE = `      # ${PE}: \${MFA_PHONE_ENROLL_ENABLED}\n      # ${PV}: \${MFA_PHONE_VERIFY_ENABLED}\n`;

/** What auth gets per managed key: GoTrue's default when unset, a normalised value, or INVALID:<raw>. */
async function runs(): Promise<Record<string, string>> {
  const asked = await effectiveServiceEnv(docker(), "auth");
  // null = compose was not asked (or could not render): every answer below would be the panel's own fallback.
  expect(asked, "docker compose config must answer, or this test checks nothing").not.toBeNull();
  const env = asked ?? {};
  const norm = (k: string, v: string | undefined) => {
    if (v === undefined || v === "") return GOTRUE_DEFAULT[k];
    if (k === M) return /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/.test(v) ? String(Number(v)) : `INVALID:${v}`;
    if (TRUE.includes(v)) return "true";
    if (FALSE.includes(v)) return "false";
    return `INVALID:${v}`;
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
  for (const k of Object.keys(GOTRUE_DEFAULT)) {
    expect(after[k].startsWith("INVALID:"), `save returned 200 and auth now gets ${k}=${after[k]}`).toBe(false);
  }
  const sent = Object.keys(body).map((k) => SETTING_KEY[k]);
  for (const k of Object.keys(GOTRUE_DEFAULT)) {
    if (sent.includes(k)) continue;
    expect(after[k], `${k} was not sent but auth now runs ${after[k]} instead of ${before[k]}`).toBe(before[k]);
  }
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-attack-r9-"));
  await fsp.mkdir(docker(), { recursive: true });
  mocks.projectFind.mockReset().mockResolvedValue({ slug: "acme", status: "active", envVars: [] });
  mocks.upsert.mockReset().mockResolvedValue(undefined);
  mocks.recreate.mockReset().mockResolvedValue(["auth"]);
  mocks.unlessDeleting.mockReset().mockImplementation(async (_dir: string, fn: () => Promise<unknown>) => fn());
});

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true });
});

describe.skipIf(!hasDocker || process.env.SMT_VERIFY_COMPOSE_CONFIG === "0")(
  "round 9: a save never hands auth a value GoTrue cannot parse or the panel cannot show",
  () => {
    it("a dormant MFA_PHONE_ENROLL_ENABLED=on with no phone lines (live: auth fails to boot)", async () => {
      await attack(MAP, `MFA_PHONE_ENROLL_ENABLED=on\n`, { maxEnrolledFactors: 3 });
    });

    it("a dormant MFA_PHONE_VERIFY_ENABLED=enabled under the stock commented-out phone lines", async () => {
      await attack(MAP + STOCK_PHONE, `MFA_PHONE_VERIFY_ENABLED=enabled\n`, { maxEnrolledFactors: 3 });
    });

    it("a dormant MFA_TOTP_VERIFY_ENABLED=yes with no verify line, on a cap save", async () => {
      await attack(MAP, `MFA_TOTP_VERIFY_ENABLED=yes\n`, { maxEnrolledFactors: 3 });
    });

    it('a dormant MFA_TOTP_VERIFY_ENABLED="true " (trailing space) on a cap save', async () => {
      await attack(MAP, `MFA_TOTP_VERIFY_ENABLED="true "\n`, { maxEnrolledFactors: 3 });
    });

    it('a dormant MFA_MAX_ENROLLED_FACTORS=" 3" on an enrol save', async () => {
      await attack(MAP, `MFA_MAX_ENROLLED_FACTORS=" 3"\n`, { totpEnrollEnabled: true });
    });

    it("a stale GOTRUE_MFA_PHONE_ENROLL_ENABLED=on in .env with no phone line", async () => {
      await attack(MAP, `${PE}=on\n`, { totpVerifyEnabled: true });
    });

    it("a cap auth already runs as inf is not shown or kept as the default 10 on a save", async () => {
      await attack(MAP + `      ${M}: inf\n`, ``, { totpEnrollEnabled: true });
    });

    it("control: a plain stock project still saves", async () => {
      await fsp.writeFile(path.join(docker(), "docker-compose.yml"), MAP);
      await fsp.writeFile(path.join(docker(), ".env"), `POSTGRES_PASSWORD=throwaway\n`);
      const r = await saveMfa("p1", { maxEnrolledFactors: 3 });
      expect(r.ok).toBe(true);
      expect((await runs())[M]).toBe("3");
    });
  },
);

describe("round 9: a save does not start or recreate auth outside the project's lifecycle", () => {
  const COMPOSE = MAP + `      ${E}: \${GOTRUE_MFA_TOTP_ENROLL_ENABLED:-true}\n`;

  it("a paused project is refused (resume uses compose start, which would not apply it) and nothing is started", async () => {
    await fsp.writeFile(path.join(docker(), "docker-compose.yml"), COMPOSE);
    await fsp.writeFile(path.join(docker(), ".env"), `POSTGRES_PASSWORD=throwaway\n`);
    mocks.projectFind.mockResolvedValue({ slug: "acme", status: "paused", envVars: [] });
    const r = await saveMfa("p1", { maxEnrolledFactors: 3 });
    expect(mocks.recreate).not.toHaveBeenCalled();
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(409);
    expect(await read("docker-compose.yml")).toBe(COMPOSE);
    expect(await read(".env")).toBe(`POSTGRES_PASSWORD=throwaway\n`);
    expect(mocks.upsert).not.toHaveBeenCalled();
  });

  it("a provider save on a paused project does not start auth either (same recreate path)", async () => {
    await fsp.writeFile(path.join(docker(), "docker-compose.yml"), COMPOSE);
    await fsp.writeFile(path.join(docker(), ".env"), `POSTGRES_PASSWORD=throwaway\n`);
    mocks.projectFind.mockResolvedValue({
      slug: "acme",
      status: "paused",
      envVars: [{ key: "API_EXTERNAL_URL", value: "https://api.example.test" }],
    });
    const r = await saveProvider("p1", { provider: "github", enabled: false });
    expect(mocks.recreate).not.toHaveBeenCalled();
    expect(r.ok).toBe(false);
  });

  it("while a delete owns the project, nothing is written and auth is not recreated", async () => {
    await fsp.writeFile(path.join(docker(), "docker-compose.yml"), COMPOSE);
    await fsp.writeFile(path.join(docker(), ".env"), `POSTGRES_PASSWORD=throwaway\n`);
    mocks.unlessDeleting.mockImplementation(async () => {
      throw new Error("the project is being deleted; nothing was started");
    });
    const r = await saveMfa("p1", { maxEnrolledFactors: 3 }).catch((e: unknown) => ({ ok: false as const, status: 409, thrown: e }));
    expect(mocks.recreate).not.toHaveBeenCalled();
    expect(r.ok).toBe(false);
    expect(await read("docker-compose.yml")).toBe(COMPOSE);
    expect(await read(".env")).toBe(`POSTGRES_PASSWORD=throwaway\n`);
    expect(mocks.upsert).not.toHaveBeenCalled();
  });
});
