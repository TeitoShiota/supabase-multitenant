import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { load } from "js-yaml";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Reviewer attack cases, round 5: lines in the auth service that are not in its `environment:` block,
 * and a managed value written over two lines.
 *
 * - Key detection (`hasActiveKey`) and the re-point both scan the whole auth service. A managed key
 *   in an `x-*` field or in `labels` therefore counts as present: nothing is added to `environment:`,
 *   the save returns 200, and auth never gets the variable. The provider save shares the check.
 * - YAML folds a plain scalar over lines (`KEY:` then `5` on the next, deeper line). The re-point puts
 *   the panel variable on the key line and keeps `5`, so compose renders `3 5`, and GoTrue v2.200.0
 *   refuses to boot: "converting '3 5' to type float64".
 *
 * Same rule as rounds 3 and 4: a save either refuses (status >= 400, compose untouched, nothing
 * recreated) or reports success and auth then runs the saved value. The compose file stays valid YAML.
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

import { saveMfa, saveProvider } from "@/lib/auth-provider-settings";

type Compose = {
  services: Record<
    string,
    { environment?: Record<string, unknown> | string[] }
  >;
};

/** `${A}`, `${A:-d}`, nested `${A:-${B:-d}}` resolved against an env map (compose semantics). */
function interpolate(value: string, vars: Record<string, string>): string {
  let out = value;
  for (let i = 0; i < 6; i++) {
    out = out.replace(
      /\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^${}]*))?\}/g,
      (_m, name: string, def?: string) =>
        vars[name] !== undefined && vars[name] !== ""
          ? vars[name]
          : (def ?? ""),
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
const composeText = () =>
  fsp.readFile(path.join(docker(), "docker-compose.yml"), "utf8");

/** What the auth container gets for `key`, after parsing the compose file as YAML like compose does. */
async function effective(key: string): Promise<string | undefined> {
  const compose = load(await composeText()) as Compose;
  const env = compose.services.auth?.environment;
  const vars = envMap(await fsp.readFile(path.join(docker(), ".env"), "utf8"));
  let raw: unknown;
  if (Array.isArray(env))
    raw = env.find((e) => e.startsWith(`${key}=`))?.slice(key.length + 1);
  else raw = env?.[key];
  return raw === undefined || raw === null
    ? undefined
    : interpolate(String(raw), vars);
}

let envVars: Array<{ key: string; value: string }>;

async function setup(compose: string, env: Record<string, string>) {
  await fsp.writeFile(path.join(docker(), "docker-compose.yml"), compose);
  const lines = Object.entries(env).map(([k, v]) => `${k}=${v}`);
  await fsp.writeFile(
    path.join(docker(), ".env"),
    ["POSTGRES_PASSWORD=keepme", ...lines].join("\n") + "\n",
  );
  envVars = Object.entries(env).map(([key, value]) => ({ key, value }));
}

/** A save that reports success must be what auth runs with; a refusal must leave docker alone. */
async function expectHonest(
  r: { ok: boolean; status?: number },
  key: string,
  saved: string,
  before: string,
): Promise<void> {
  const text = await composeText();
  expect(() => load(text), "compose file must stay valid YAML").not.toThrow();
  if (r.ok) {
    expect(await effective(key)).toBe(saved);
  } else {
    expect(r.status).toBeGreaterThanOrEqual(400);
    expect(mocks.recreate).not.toHaveBeenCalled();
    expect(text).toBe(before);
  }
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-attack-r5-"));
  await fsp.mkdir(docker(), { recursive: true });
  mocks.projectFind
    .mockReset()
    .mockImplementation(async () => ({ slug: "acme", status: "active", envVars: [...envVars] }));
  mocks.upsert
    .mockReset()
    .mockImplementation(
      async (a: { create: { key: string; value: string } }) => {
        envVars = [
          ...envVars.filter((e) => e.key !== a.create.key),
          { key: a.create.key, value: a.create.value },
        ];
      },
    );
  mocks.recreate.mockReset().mockResolvedValue(["auth"]);
});

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true });
});

describe("round 5: only the environment block of auth counts, and a managed value must be one line", () => {
  it('a managed key whose value continues on the next line is not re-pointed into "3 5"', async () => {
    // YAML folds a plain scalar over lines: `KEY:\n  5` is the value `5`. The rewrite puts the panel
    // variable on the key's line and leaves `5` below it, so compose renders `3 5`. Live:
    // supabase/gotrue:v2.200.0 exits with "converting '3 5' to type float64".
    const compose = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_API_HOST: 0.0.0.0
      GOTRUE_MFA_MAX_ENROLLED_FACTORS:
        5
  rest:
    image: postgrest
`;
    await setup(compose, {});

    const r = await saveMfa("p1", { maxEnrolledFactors: 3 });

    await expectHonest(r, "GOTRUE_MFA_MAX_ENROLLED_FACTORS", "3", compose);
  });

  it("a managed key set in an x-* field of auth does not count as passed through to the container", async () => {
    // `hasActiveKey` scans the whole service, so the key in `x-defaults` looks present, nothing is
    // added to `environment:`, the save returns 200 and auth never gets the variable.
    const compose = `services:
  auth:
    image: supabase/gotrue
    x-defaults:
      GOTRUE_MFA_TOTP_ENROLL_ENABLED: "true"
    environment:
      GOTRUE_API_HOST: 0.0.0.0
  rest:
    image: postgrest
`;
    await setup(compose, {});

    const r = await saveMfa("p1", {
      totpEnrollEnabled: false,
      totpVerifyEnabled: false,
    });

    await expectHonest(r, "GOTRUE_MFA_TOTP_ENROLL_ENABLED", "false", compose);
  });

  it("a managed key in the labels list of auth is neither re-pointed there nor taken for an env line", async () => {
    const compose = `services:
  auth:
    image: supabase/gotrue
    labels:
      - GOTRUE_MFA_MAX_ENROLLED_FACTORS=5
    environment:
      GOTRUE_API_HOST: 0.0.0.0
  rest:
    image: postgrest
`;
    await setup(compose, {});

    const r = await saveMfa("p1", { maxEnrolledFactors: 3 });

    await expectHonest(r, "GOTRUE_MFA_MAX_ENROLLED_FACTORS", "3", compose);
  });

  it("a managed key in a map below environment (an x-* field after it) does not hide the missing env line", async () => {
    const compose = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_API_HOST: 0.0.0.0
    x-ops:
      GOTRUE_MFA_MAX_ENROLLED_FACTORS: 5
  rest:
    image: postgrest
`;
    await setup(compose, {});

    const r = await saveMfa("p1", { maxEnrolledFactors: 3 });

    await expectHonest(r, "GOTRUE_MFA_MAX_ENROLLED_FACTORS", "3", compose);
  });

  it("a provider key set in an x-* field of auth does not stop the provider save adding the env line", async () => {
    const compose = `services:
  auth:
    image: supabase/gotrue
    x-defaults:
      GOTRUE_EXTERNAL_GITHUB_ENABLED: "true"
    environment:
      GOTRUE_API_HOST: 0.0.0.0
  rest:
    image: postgrest
`;
    await setup(compose, { API_EXTERNAL_URL: "https://api.example.test" });

    const r = await saveProvider("p1", { provider: "github", enabled: false });

    await expectHonest(r, "GOTRUE_EXTERNAL_GITHUB_ENABLED", "false", compose);
  });
});
