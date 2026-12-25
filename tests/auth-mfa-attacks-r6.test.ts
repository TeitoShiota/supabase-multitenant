import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { load } from "js-yaml";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Reviewer attack cases, round 6: the panel's picture of what auth runs is not compose's.
 *
 * Class A, "the file the panel edits is not (all of) what compose loads". Compose also loads
 * `docker-compose.override.yml` (and `compose.override.yaml`) next to the main file, prefers
 * `compose.yaml` over `docker-compose.yml` when both exist, and honours `COMPOSE_FILE` from the
 * project's `.env`. A managed key set in any of those wins over the line the panel wrote, so the save
 * returns 200 and auth runs the operator's value. Checked live with `docker compose config` (v5.8.1
 * on the host, v2.40.3 in the panel image).
 *
 * Class B, "the panel reads settings only from its own variables". A compose line with a default or a
 * hard-coded value (`${MFA_TOTP_VERIFY_ENABLED:-false}`, `GOTRUE_MFA_MAX_ENROLLED_FACTORS: 3`) is kept
 * as the innermost fallback by the re-point, so auth runs it, but `readMfa`/`mfaView` show GoTrue's
 * defaults (verify on, cap 10). The enrol-needs-verify rule is checked against that wrong picture, so
 * a save of `{ totpEnrollEnabled: true }` returns 200 and auth runs enrol on, verify off: the state
 * the validation exists to refuse.
 *
 * Same rule as rounds 3 to 5: a save either refuses (status >= 400, compose untouched, nothing
 * recreated) or reports success and auth then runs what the panel says.
 */

const mocks = vi.hoisted(() => ({
  projectFind: vi.fn(),
  upsert: vi.fn(),
  recreate: vi.fn(),
  dir: "",
}));

vi.mock("@/lib/db", () => ({
  prisma: {
    project: { findUnique: mocks.projectFind },
    projectEnvVar: { upsert: mocks.upsert }, $transaction: (ops: Promise<unknown>[]) => Promise.all(ops),
  },
}));
vi.mock("@/lib/paths", async (importOriginal) => ({ ...(await importOriginal<typeof import('@/lib/paths')>()), getProjectsBasePath: () => mocks.dir }));
vi.mock("@/lib/service-groups", () => ({ recreateServices: mocks.recreate, projectIsUp: async () => true, runUnlessDeleting: async (_d: string, fn: () => Promise<unknown>) => fn(), ServiceGroupError: class ServiceGroupError extends Error {} }));

import { readMfa, saveMfa } from "@/lib/auth-provider-settings";

type Service = { environment?: Record<string, unknown> | string[] };
type Compose = { services?: Record<string, Service> };

function interpolate(value: string, vars: Record<string, string>): string {
  let out = value;
  for (let i = 0; i < 6; i++) {
    out = out.replace(
      /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^${}]*))?\}/g,
      (_m, name: string, def?: string) =>
        vars[name] !== undefined && vars[name] !== "" ? vars[name] : (def ?? ""),
    );
  }
  return out;
}

function envMap(text: string): Record<string, string> {
  return Object.fromEntries(
    text
      .split("\n")
      .map((l) => /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(l))
      .filter((m): m is RegExpExecArray => m !== null)
      .map((m) => [m[1], m[2]]),
  );
}

const docker = () => path.join(mocks.dir, "acme", "docker");
const read = (f: string) => fsp.readFile(path.join(docker(), f), "utf8");
const exists = (f: string) =>
  fsp.access(path.join(docker(), f)).then(
    () => true,
    () => false,
  );

function serviceEnv(service: Service | undefined): Record<string, string> {
  const env = service?.environment;
  if (!env) return {};
  if (Array.isArray(env)) {
    return Object.fromEntries(
      env.map((e) => [e.slice(0, e.indexOf("=")), e.slice(e.indexOf("=") + 1)]),
    );
  }
  return Object.fromEntries(Object.entries(env).map(([k, v]) => [k, String(v)]));
}

/**
 * The files compose loads, in order, the way `docker compose` picks them in the project dir:
 * COMPOSE_FILE from `.env`, else compose.yaml / docker-compose.yml (first found) plus its override.
 */
async function loadedFiles(vars: Record<string, string>): Promise<string[]> {
  if (vars.COMPOSE_FILE) return vars.COMPOSE_FILE.split(":");
  for (const [main, overrides] of [
    ["compose.yaml", ["compose.override.yaml"]],
    ["compose.yml", ["compose.override.yml"]],
    ["docker-compose.yml", ["docker-compose.override.yml", "docker-compose.override.yaml"]],
  ] as const) {
    if (await exists(main)) {
      const out: string[] = [main];
      for (const o of overrides) if (await exists(o)) out.push(o);
      return out;
    }
  }
  return [];
}

/** What the auth container gets for `key`: later files override earlier ones per key, like compose. */
async function effective(key: string): Promise<string | undefined> {
  const vars = envMap(await read(".env"));
  let raw: string | undefined;
  for (const f of await loadedFiles(vars)) {
    const env = serviceEnv((load(await read(f)) as Compose).services?.auth);
    if (key in env) raw = env[key];
  }
  return raw === undefined ? undefined : interpolate(raw, vars);
}

let envVars: Array<{ key: string; value: string }>;

async function setup(files: Record<string, string>, env: Record<string, string>) {
  for (const [f, text] of Object.entries(files)) {
    await fsp.writeFile(path.join(docker(), f), text);
  }
  const lines = Object.entries(env).map(([k, v]) => `${k}=${v}`);
  await fsp.writeFile(
    path.join(docker(), ".env"),
    ["POSTGRES_PASSWORD=keepme", ...lines].join("\n") + "\n",
  );
  envVars = Object.entries(env).map(([key, value]) => ({ key, value }));
}

const MAIN = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_API_HOST: 0.0.0.0
  rest:
    image: postgrest
`;

async function expectHonest(
  r: { ok: boolean; status?: number },
  expected: Record<string, string>,
  before: Record<string, string>,
): Promise<void> {
  if (r.ok) {
    for (const [key, value] of Object.entries(expected)) {
      expect(await effective(key), key).toBe(value);
    }
  } else {
    expect(r.status).toBeGreaterThanOrEqual(400);
    expect(mocks.recreate).not.toHaveBeenCalled();
    for (const [f, text] of Object.entries(before)) expect(await read(f), f).toBe(text);
  }
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-attack-r6-"));
  await fsp.mkdir(docker(), { recursive: true });
  mocks.projectFind
    .mockReset()
    .mockImplementation(async () => ({ slug: "acme", status: "active", envVars: [...envVars] }));
  mocks.upsert
    .mockReset()
    .mockImplementation(async (a: { create: { key: string; value: string } }) => {
      envVars = [
        ...envVars.filter((e) => e.key !== a.create.key),
        { key: a.create.key, value: a.create.value },
      ];
    });
  mocks.recreate.mockReset().mockResolvedValue(["auth"]);
});

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true });
});

describe("round 6 A: every file compose loads counts, not only docker-compose.yml", () => {
  const OVERRIDE = `services:
  auth:
    environment:
      GOTRUE_MFA_TOTP_ENROLL_ENABLED: "true"
      GOTRUE_MFA_MAX_ENROLLED_FACTORS: "7"
`;

  it.each(["docker-compose.override.yml", "docker-compose.override.yaml"])(
    "a managed key set in %s does not let a save report a value auth never runs",
    async (overrideName) => {
      const files = { "docker-compose.yml": MAIN, [overrideName]: OVERRIDE };
      await setup(files, {});

      const r = await saveMfa("p1", {
        totpEnrollEnabled: false,
        totpVerifyEnabled: false,
        maxEnrolledFactors: 2,
      });

      await expectHonest(
        r,
        {
          GOTRUE_MFA_TOTP_ENROLL_ENABLED: "false",
          GOTRUE_MFA_MAX_ENROLLED_FACTORS: "2",
        },
        files,
      );
    },
  );

  it("compose.yaml next to docker-compose.yml is what compose loads, so editing only docker-compose.yml is not a save", async () => {
    // Live: `Found multiple config files ... Using compose.yaml` (v5.8.1 and v2.40.3).
    const files = {
      "docker-compose.yml": MAIN,
      "compose.yaml": MAIN.replace(
        "GOTRUE_API_HOST: 0.0.0.0",
        'GOTRUE_API_HOST: 0.0.0.0\n      GOTRUE_MFA_TOTP_ENROLL_ENABLED: "true"',
      ),
    };
    await setup(files, {});

    const r = await saveMfa("p1", { totpEnrollEnabled: false, totpVerifyEnabled: false });

    await expectHonest(r, { GOTRUE_MFA_TOTP_ENROLL_ENABLED: "false" }, files);
  });

  it("COMPOSE_FILE in the project .env adds a file whose managed key wins", async () => {
    const files = {
      "docker-compose.yml": MAIN,
      "mfa.yml": `services:\n  auth:\n    environment:\n      GOTRUE_MFA_TOTP_ENROLL_ENABLED: "true"\n`,
    };
    await setup(files, { COMPOSE_FILE: "docker-compose.yml:mfa.yml" });

    const r = await saveMfa("p1", { totpEnrollEnabled: false, totpVerifyEnabled: false });

    await expectHonest(r, { GOTRUE_MFA_TOTP_ENROLL_ENABLED: "false" }, files);
  });

  it("an override file without managed keys does not block a save (control)", async () => {
    const files = {
      "docker-compose.yml": MAIN,
      "docker-compose.override.yml": `services:\n  auth:\n    environment:\n      GOTRUE_SITE_URL: https://app.example.test\n`,
    };
    await setup(files, {});

    const r = await saveMfa("p1", { totpEnrollEnabled: false, totpVerifyEnabled: false });

    expect(r.ok).toBe(true);
    expect(await effective("GOTRUE_MFA_TOTP_ENROLL_ENABLED")).toBe("false");
  });
});

describe("round 6 B: the settings the panel shows and validates against are the ones auth runs", () => {
  const VERIFY_OFF = MAIN.replace(
    "GOTRUE_API_HOST: 0.0.0.0",
    "GOTRUE_API_HOST: 0.0.0.0\n      GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${MFA_TOTP_ENROLL_ENABLED:-false}\n      GOTRUE_MFA_TOTP_VERIFY_ENABLED: ${MFA_TOTP_VERIFY_ENABLED:-false}",
  );
  const HARD_CAP = MAIN.replace(
    "GOTRUE_API_HOST: 0.0.0.0",
    "GOTRUE_API_HOST: 0.0.0.0\n      GOTRUE_MFA_MAX_ENROLLED_FACTORS: 3",
  );

  it("a save cannot leave auth running TOTP enrolment on with verification off", async () => {
    // The operator turned TOTP off with compose defaults. The panel thinks verify is on (GoTrue's
    // default), so { totpEnrollEnabled: true } passes validation, and auth runs enrol=true verify=false.
    const files = { "docker-compose.yml": VERIFY_OFF };
    await setup(files, {});

    const r = await saveMfa("p1", { totpEnrollEnabled: true });

    if (r.ok) {
      const enroll = await effective("GOTRUE_MFA_TOTP_ENROLL_ENABLED");
      const verify = await effective("GOTRUE_MFA_TOTP_VERIFY_ENABLED");
      expect({ enroll, verify }).not.toEqual({ enroll: "true", verify: "false" });
    } else {
      expect(r.status).toBe(400);
      expect(mocks.recreate).not.toHaveBeenCalled();
      expect(await read("docker-compose.yml")).toBe(VERIFY_OFF);
    }
  });

  it("readMfa shows the TOTP settings a compose default makes auth run", async () => {
    await setup({ "docker-compose.yml": VERIFY_OFF }, {});

    const view = await readMfa("p1");

    expect(view?.totpEnrollEnabled).toBe(false);
    expect(view?.totpVerifyEnabled).toBe(false);
  });

  it("readMfa shows a hard-coded factor cap, not GoTrue's default", async () => {
    await setup({ "docker-compose.yml": HARD_CAP }, {});

    const view = await readMfa("p1");

    expect(view?.maxEnrolledFactors).toBe(3);
  });

  it("the settings a partial save returns are the ones auth then runs", async () => {
    await setup({ "docker-compose.yml": HARD_CAP }, {});

    const r = await saveMfa("p1", { totpVerifyEnabled: true });

    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(String(r.mfa.maxEnrolledFactors)).toBe(await effective("GOTRUE_MFA_MAX_ENROLLED_FACTORS"));
  });
});
