import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { mfaViewFromCompose, resolveComposeValue } from "@/lib/auth-providers";
import { effectiveServiceEnv } from "@/lib/compose-config";

/**
 * The panel reads MFA settings the way compose resolves them (defaults, hard-coded values, the
 * project's .env), and refuses a save when a file it does not edit could decide the value.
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

describe("resolveComposeValue", () => {
  it.each([
    ["${A}", {}, ""],
    ["${A}", { A: "x" }, "x"],
    ["${A:-d}", {}, "d"],
    ["${A:-d}", { A: "" }, "d"],
    ["${A-d}", { A: "" }, ""],
    ["${A-d}", {}, "d"],
    ["${A:-${B:-z}}", {}, "z"],
    ["${A:-${B:-z}}", { B: "y" }, "y"],
    ["pre-${A:-1}-post", {}, "pre-1-post"],
    ["a$$b", {}, "a$b"],
    ["3", {}, "3"],
  ])("%s with %j is %j", (value, vars, expected) => {
    expect(resolveComposeValue(value, vars as Record<string, string>)).toBe(expected);
  });

  it.each(["${A:?must be set}", "${A:+x}", "$A", "${A", "${1A}", "${A:-${B}"])(
    "%s is not evaluated",
    (value) => {
      expect(resolveComposeValue(value, {})).toBeNull();
    },
  );
});

const compose = (lines: string) =>
  `services:\n  auth:\n    image: gotrue\n    environment:\n      GOTRUE_API_HOST: 0.0.0.0\n${lines}  rest:\n    image: postgrest\n`;

describe("mfaViewFromCompose", () => {
  it("falls back to GoTrue's defaults and the panel variables when the compose has no MFA line", () => {
    expect(mfaViewFromCompose(compose(""), {}).view).toMatchObject({
      totpEnrollEnabled: true,
      totpVerifyEnabled: true,
      maxEnrolledFactors: 10,
    });
    expect(
      mfaViewFromCompose(compose(""), { GOTRUE_MFA_MAX_ENROLLED_FACTORS: "4" }).view.maxEnrolledFactors,
    ).toBe(4);
  });

  it("reads a compose default and a hard-coded value as auth runs them", () => {
    const text = compose(
      "      GOTRUE_MFA_TOTP_ENROLL_ENABLED: ${MFA_TOTP_ENROLL_ENABLED:-false}\n" +
        "      GOTRUE_MFA_TOTP_VERIFY_ENABLED: 'false'\n" +
        "      GOTRUE_MFA_MAX_ENROLLED_FACTORS: 3 # cap\n",
    );
    expect(mfaViewFromCompose(text, {})).toEqual({
      view: expect.objectContaining({ totpEnrollEnabled: false, totpVerifyEnabled: false, maxEnrolledFactors: 3 }),
      unresolved: [],
    });
  });

  it("the project variable wins over the line's default", () => {
    const text = compose("      GOTRUE_MFA_MAX_ENROLLED_FACTORS: ${GOTRUE_MFA_MAX_ENROLLED_FACTORS:-${MFA_MAX_ENROLLED_FACTORS:-6}}\n");
    expect(mfaViewFromCompose(text, {}).view.maxEnrolledFactors).toBe(6);
    expect(mfaViewFromCompose(text, { GOTRUE_MFA_MAX_ENROLLED_FACTORS: "2" }).view.maxEnrolledFactors).toBe(2);
  });

  it("a line it cannot evaluate is reported, not guessed", () => {
    const text = compose("      GOTRUE_MFA_MAX_ENROLLED_FACTORS: ${MFA_CAP:?set it}\n");
    expect(mfaViewFromCompose(text, {}).unresolved).toEqual(["GOTRUE_MFA_MAX_ENROLLED_FACTORS"]);
  });

  it("ignores a managed key outside auth", () => {
    const text = compose("") + "    environment:\n      GOTRUE_MFA_MAX_ENROLLED_FACTORS: 1\n";
    expect(mfaViewFromCompose(text, {}).view.maxEnrolledFactors).toBe(10);
  });
});

const docker = () => path.join(mocks.dir, "acme", "docker");
const MAIN = compose("");

async function setup(files: Record<string, string>, envText = "POSTGRES_PASSWORD=keepme\n") {
  for (const [f, text] of Object.entries(files)) {
    await fsp.mkdir(path.dirname(path.join(docker(), f)), { recursive: true });
    await fsp.writeFile(path.join(docker(), f), text);
  }
  await fsp.writeFile(path.join(docker(), ".env"), envText);
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-eff-"));
  await fsp.mkdir(docker(), { recursive: true });
  mocks.projectFind.mockReset().mockImplementation(async () => ({ slug: "acme", status: "active", envVars: [] }));
  mocks.upsert.mockReset().mockResolvedValue(undefined);
  mocks.recreate.mockReset().mockResolvedValue(["auth"]);
});

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true });
});

describe("a save refused because another compose file could decide the value", () => {
  const refused = async (files: Record<string, string>, env?: string) => {
    await setup(files, env);
    const r = await saveMfa("p1", { totpEnrollEnabled: false, totpVerifyEnabled: false });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(409);
    expect(mocks.recreate).not.toHaveBeenCalled();
    expect(mocks.upsert).not.toHaveBeenCalled();
    expect(await fsp.readFile(path.join(docker(), "docker-compose.yml"), "utf8")).toBe(MAIN);
    expect(await fsp.readFile(path.join(docker(), ".env"), "utf8")).toBe(env ?? "POSTGRES_PASSWORD=keepme\n");
  };
  const MFA_OVERRIDE = "services:\n  auth:\n    environment:\n      GOTRUE_MFA_TOTP_ENROLL_ENABLED: 'true'\n";

  it.each([
    "docker-compose.override.yml",
    "docker-compose.override.yaml",
    "compose.override.yml",
    "compose.override.yaml",
  ])("%s with a managed key", (name) => refused({ "docker-compose.yml": MAIN, [name]: MFA_OVERRIDE }));

  it.each(["compose.yaml", "compose.yml"])("%s beside docker-compose.yml", (name) =>
    refused({ "docker-compose.yml": MAIN, [name]: MAIN }),
  );

  it("COMPOSE_FILE naming a file with a managed key", () =>
    refused({ "docker-compose.yml": MAIN, "mfa.yml": MFA_OVERRIDE }, "COMPOSE_FILE=docker-compose.yml:mfa.yml\n"));

  it("COMPOSE_FILE with another separator", () =>
    refused(
      { "docker-compose.yml": MAIN, "mfa.yml": MFA_OVERRIDE },
      "COMPOSE_PATH_SEPARATOR=;\nCOMPOSE_FILE=docker-compose.yml;mfa.yml\n",
    ));

  it("COMPOSE_FILE without docker-compose.yml", () =>
    refused({ "docker-compose.yml": MAIN, "other.yml": MAIN }, "COMPOSE_FILE=other.yml\n"));

  it("COMPOSE_FILE pointing outside the project", () =>
    refused({ "docker-compose.yml": MAIN }, "COMPOSE_FILE=docker-compose.yml:../../etc/x.yml\n"));

  it("an unevaluable managed line", async () => {
    await setup({ "docker-compose.yml": compose("      GOTRUE_MFA_MAX_ENROLLED_FACTORS: ${CAP:?set}\n") });
    const r = await saveMfa("p1", { maxEnrolledFactors: 2 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(409);
    expect(mocks.recreate).not.toHaveBeenCalled();
  });
});

describe("a save that goes through", () => {
  it("an override without managed keys, or with the key only in a comment, does not block", async () => {
    await setup({
      "docker-compose.yml": MAIN,
      "docker-compose.override.yml":
        "services:\n  auth:\n    environment:\n      # GOTRUE_MFA_TOTP_ENROLL_ENABLED: true\n      GOTRUE_SITE_URL: https://x.test\n",
    });
    const r = await saveMfa("p1", { totpEnrollEnabled: false, totpVerifyEnabled: false });
    expect(r.ok).toBe(true);
  });

  it("the returned view is what the saved compose resolves to, including a kept default", async () => {
    await setup({ "docker-compose.yml": compose("      GOTRUE_MFA_MAX_ENROLLED_FACTORS: 3\n") });
    const r = await saveMfa("p1", { totpVerifyEnabled: true });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.mfa.maxEnrolledFactors).toBe(3);
  });

  it("enrolment on while verification is off by compose default is refused with 400", async () => {
    await setup({
      "docker-compose.yml": compose("      GOTRUE_MFA_TOTP_VERIFY_ENABLED: ${MFA_TOTP_VERIFY_ENABLED:-false}\n"),
    });
    const r = await saveMfa("p1", { totpEnrollEnabled: true });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.status).toBe(400);
    expect(mocks.recreate).not.toHaveBeenCalled();
  });

  it("the panel's .env value beats the DB record when both exist", async () => {
    mocks.projectFind.mockImplementation(async () => ({
      slug: "acme",
      envVars: [{ key: "GOTRUE_MFA_MAX_ENROLLED_FACTORS", value: "9" }],
    }));
    await setup(
      { "docker-compose.yml": compose("      GOTRUE_MFA_MAX_ENROLLED_FACTORS: ${GOTRUE_MFA_MAX_ENROLLED_FACTORS:-10}\n") },
      "GOTRUE_MFA_MAX_ENROLLED_FACTORS=4\n",
    );
    expect((await readMfa("p1"))?.maxEnrolledFactors).toBe(4);
  });

  it.skipIf(process.env.SMT_VERIFY_COMPOSE_CONFIG === "0")("a .env value no compose line reads does not show as running (auth runs the default)", async () => {
    await setup({ "docker-compose.yml": MAIN }, "GOTRUE_MFA_MAX_ENROLLED_FACTORS=4\nMFA_PHONE_ENROLL_ENABLED=true\n");
    // compose must really answer here, or the two lines below only check the panel's own fallback.
    expect(await effectiveServiceEnv(path.join(mocks.dir, "acme", "docker"), "auth")).not.toBeNull();
    const v = await readMfa("p1");
    expect(v?.maxEnrolledFactors).toBe(10);
    expect(v?.phoneEnabled).toBe(false);
  });
});
