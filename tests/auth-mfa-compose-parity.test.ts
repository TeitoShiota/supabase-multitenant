import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, it } from "vitest";

import { parseComposeEnvFile } from "@/lib/auth-providers";
import { effectiveServiceEnv } from "@/lib/compose-config";

/**
 * Ask the real tool: every .env quirk the fallback parser handles is compared with what
 * `docker compose config` itself renders for the same file. Skipped when docker is not installed.
 */
const hasDocker = (() => {
  try {
    execFileSync("docker", ["compose", "version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

const CASES: Array<[string, string]> = [
  ["plain", "A=1\n"],
  ["inline comment", "A=false # ops\n"],
  ["tab before comment", "A=false\t# ops\n"],
  ["hash without space", "A=x#y\n"],
  ["double quoted + comment", 'A="false" # ops\n'],
  ["double quoted with spaces", 'A="x y"\n'],
  ["single quoted keeps hash", "A='x # y'\n"],
  ["export prefix", "export A=1\n"],
  ["CRLF", "A=1\r\nB=2\r\n"],
  ["interpolate earlier var", "O=false\nA=${O}\n"],
  ["interpolate default", "A=${NOPE:-false}\n"],
  ["interpolate in quotes", 'A="${NOPE:-d} z"\n'],
  ["empty value", "A=\n"],
  ["spaces around =", "A = 1\n"],
  ["last definition wins", "A=1\nA=2\n"],
  ["commented out", "# A=1\nB=2\n"],
];

describe.skipIf(!hasDocker || process.env.SMT_VERIFY_COMPOSE_CONFIG === "0")("fallback .env parser agrees with docker compose config", () => {
  it.each(CASES)("%s", async (_name, envText) => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "smt-parity-"));
    try {
      const vars = Object.keys(parseComposeEnvFile(envText));
      const names = ["A", "B", ...vars.filter((v) => v !== "A" && v !== "B")];
      const lines = names.map((n) => `      V_${n.replace(/[^A-Za-z0-9_]/g, "_")}: "\${${n}-<unset>}"`).join("\n");
      writeFileSync(path.join(dir, "docker-compose.yml"), `services:\n  auth:\n    image: x\n    environment:\n${lines}\n`);
      writeFileSync(path.join(dir, ".env"), envText);
      const real = await effectiveServiceEnv(dir, "auth");
      expect(real, "docker compose config must render").not.toBeNull();
      const mine = parseComposeEnvFile(envText);
      for (const n of names) {
        const want = real![`V_${n.replace(/[^A-Za-z0-9_]/g, "_")}`];
        expect(mine[n] ?? "<unset>", `${n}`).toBe(want);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
