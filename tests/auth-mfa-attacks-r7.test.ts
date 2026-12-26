import { promises as fsp } from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * Reviewer attack cases, round 7: the panel's model of compose's INPUTS is not compose's.
 *
 * Round 6 taught the panel to evaluate the auth environment lines with compose interpolation, but
 * the variables it evaluates them against come from its own `.env` reader plus the panel's database
 * records, and that is not what compose reads. Compose (v5.8.1 on the host and v2.40.3 in the panel
 * image, both checked with `docker compose config --format json auth`) strips an inline ` # comment`
 * from a `.env` value, also after a quoted value, interpolates `${OTHER}` / `${X:-d}` inside `.env`,
 * passes a value-less `KEY:` (map) or `- KEY` (list) environment entry through from `.env`, reads
 * CRLF compose files, and never sees the panel's database records. The same reader decides
 * `COMPOSE_FILE`, so an overlay named with a trailing comment or through `${VAR}` escapes the check.
 *
 * Every expected value below is what live compose gave auth for the same files. Each case has auth
 * running TOTP verification OFF, so a save of `{ totpEnrollEnabled: true }` must be refused (the
 * enrol-needs-verify rule exists for exactly this), or the overlay cases refused because another
 * file decides the value. Either way: status >= 400, files byte-identical, nothing recreated.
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

const E = "GOTRUE_MFA_TOTP_ENROLL_ENABLED";
const V = "GOTRUE_MFA_TOTP_VERIFY_ENABLED";

const docker = () => path.join(mocks.dir, "acme", "docker");
const read = (f: string) => fsp.readFile(path.join(docker(), f), "utf8");

let envVars: Array<{ key: string; value: string }>;

const HEAD = `services:
  auth:
    image: supabase/gotrue
    environment:
      GOTRUE_SITE_URL: http://x
`;
const stock = (k: string, legacy: string, d: string) => `      ${k}: \${${k}:-\${${legacy}:-${d}}}`;
// The template the panel writes for an existing project: enrol off, verify on unless .env says otherwise.
const STOCK =
  HEAD +
  [stock(E, "MFA_TOTP_ENROLL_ENABLED", "false"), stock(V, "MFA_TOTP_VERIFY_ENABLED", "true")].join("\n") +
  "\n";

async function setup(files: Record<string, string>, records: Array<{ key: string; value: string }> = []) {
  for (const [f, text] of Object.entries(files)) await fsp.writeFile(path.join(docker(), f), text);
  envVars = records;
}

async function snapshot(files: Record<string, string>): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const f of Object.keys(files)) out[f] = await read(f);
  return out;
}

async function expectRefusedUntouched(
  r: { ok: boolean; status?: number },
  before: Record<string, string>,
): Promise<void> {
  expect(r.ok, "save reported OK while auth would run enrol on, verify off").toBe(false);
  expect(r.status).toBeGreaterThanOrEqual(400);
  expect(mocks.recreate).not.toHaveBeenCalled();
  for (const [f, text] of Object.entries(before)) expect(await read(f), f).toBe(text);
}

beforeEach(async () => {
  mocks.dir = await fsp.mkdtemp(path.join(os.tmpdir(), "smt-mfa-attack-r7-"));
  await fsp.mkdir(docker(), { recursive: true });
  envVars = [];
  mocks.projectFind
    .mockReset()
    .mockImplementation(async () => ({ slug: "acme", status: "active", envVars: [...envVars] }));
  mocks.upsert
    .mockReset()
    .mockImplementation(async (a: { create: { key: string; value: string } }) => {
      envVars = [...envVars.filter((e) => e.key !== a.create.key), { key: a.create.key, value: a.create.value }];
    });
  mocks.recreate.mockReset().mockResolvedValue(["auth"]);
});

afterEach(async () => {
  await fsp.rm(mocks.dir, { recursive: true, force: true });
});

describe("round 7 A: .env values are read the way compose reads them", () => {
  // name, .env text. Live compose gives auth verify "false" for every one.
  const cases: Array<[string, string]> = [
    ["an inline comment after the value", `${V}=false # ops: verify off\n`],
    ["an inline comment after a legacy MFA_* value", `MFA_TOTP_VERIFY_ENABLED=false # ops\n`],
    ["an inline comment after a quoted value", `${V}="false" # ops\n`],
    ["a value that interpolates another .env variable", `OFF=false\n${V}=\${OFF}\n`],
    ["a value with an interpolated default", `${V}=\${NOPE:-false}\n`],
  ];

  it.each(cases)("%s: readMfa shows verify off, as auth runs it", async (_name, env) => {
    await setup({ "docker-compose.yml": STOCK, ".env": env });
    const view = await readMfa("p1");
    expect(view?.totpVerifyEnabled).toBe(false);
    expect(view?.totpEnrollEnabled).toBe(false);
  });

  it.each(cases)("%s: enrolling without verification is refused, nothing written", async (_name, env) => {
    const files = { "docker-compose.yml": STOCK, ".env": env };
    await setup(files);
    const before = await snapshot(files);
    const r = await saveMfa("p1", { totpEnrollEnabled: true });
    await expectRefusedUntouched(r, before);
  });
});

describe("round 7 B: compose shapes and inputs the resolver models differently", () => {
  it("a value-less `KEY:` entry passes the .env value through (live: verify false)", async () => {
    const files = {
      "docker-compose.yml": HEAD + stock(E, "MFA_TOTP_ENROLL_ENABLED", "false") + `\n      ${V}:\n`,
      ".env": `${V}=false\n`,
    };
    await setup(files);
    expect((await readMfa("p1"))?.totpVerifyEnabled).toBe(false);
    const before = await snapshot(files);
    await expectRefusedUntouched(await saveMfa("p1", { totpEnrollEnabled: true }), before);
  });

  it("a CRLF compose file is read like compose reads it (live: enrol false, verify false)", async () => {
    const files = { "docker-compose.yml": STOCK.replace(/\n/g, "\r\n"), ".env": `${V}=false\n` };
    await setup(files);
    const view = await readMfa("p1");
    expect(view?.totpEnrollEnabled).toBe(false);
    expect(view?.totpVerifyEnabled).toBe(false);
  });

  it("a panel database record compose never sees does not decide the view (live: verify false)", async () => {
    const files = {
      "docker-compose.yml": HEAD + `      ${E}: \${${E}:-false}\n      ${V}: \${${V}:-false}\n`,
      ".env": `POSTGRES_PASSWORD=keepme\n`,
    };
    await setup(files, [{ key: V, value: "true" }]);
    expect((await readMfa("p1"))?.totpVerifyEnabled).toBe(false);
    const before = await snapshot(files);
    await expectRefusedUntouched(await saveMfa("p1", { totpEnrollEnabled: true }), before);
  });
});

describe("round 7 C: COMPOSE_FILE is read the way compose reads it", () => {
  const MAIN = HEAD + `      ${E}: \${${E}:-false}\n      ${V}: \${${V}:-true}\n`;
  const OVERLAY = `services:\n  auth:\n    environment:\n      ${E}: "false"\n`;

  it.each([
    ["with a trailing comment", `COMPOSE_FILE=docker-compose.yml:mfa.yml # ops overlay\n`],
    ["through an interpolated variable", `OVL=mfa.yml\nCOMPOSE_FILE=docker-compose.yml:\${OVL}\n`],
  ])("an overlay named %s still blocks the save (live: auth keeps enrol false)", async (_n, env) => {
    const files = { "docker-compose.yml": MAIN, "mfa.yml": OVERLAY, ".env": env };
    await setup(files);
    const before = await snapshot(files);
    await expectRefusedUntouched(await saveMfa("p1", { totpEnrollEnabled: true }), before);
  });
});

describe("round 7 controls", () => {
  it("a plain .env value still decides the view and the validation", async () => {
    const files = { "docker-compose.yml": STOCK, ".env": `${V}=false\n` };
    await setup(files);
    expect((await readMfa("p1"))?.totpVerifyEnabled).toBe(false);
    const r = await saveMfa("p1", { totpEnrollEnabled: true });
    expect(r.ok).toBe(false);
  });

  it("a stock project still saves enrol on with verify on", async () => {
    await setup({ "docker-compose.yml": STOCK, ".env": `POSTGRES_PASSWORD=keepme\n` });
    const r = await saveMfa("p1", { totpEnrollEnabled: true });
    expect(r.ok).toBe(true);
    expect(mocks.recreate).toHaveBeenCalledTimes(1);
  });
});
