import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { volumesFromRefusals } from "@/lib/compose-binds";

/**
 * Class: which service keys of the resolved config make the daemon mount something the check never
 * probes. `volumes_from: container:<x>` hands the service every mount of a container outside the
 * project. Allow-list: only `<service in this file>[:ro|:rw]` is known (that service's own mounts are
 * probed); everything else is refused, never skipped.
 */
const svc = (volumes_from: unknown, extra: Record<string, unknown> = {}) => ({
  services: { db: { image: "alpine", volumes_from }, other: { image: "alpine" }, ...extra },
});

describe("volumesFromRefusals: allow-list of volumes_from members", () => {
  const refused = [
    "container:helper",
    "container:helper:ro",
    "container:helper:rw",
    "container:",
    "container:a:b:c",
    "CONTAINER:helper",
    "Container:helper",
    " container:helper",
    "container:helper ",
    "container",
    "ghost",
    "ghost:ro",
    "other:z",
    "other:ro:rw",
    "other:",
    ":ro",
    "",
    "service:ghost",
    "../other",
    "other/..",
  ];
  for (const entry of refused) {
    it(`refuses ${JSON.stringify(entry)}`, () => {
      expect(volumesFromRefusals(svc([entry])).length).toBe(1);
    });
  }

  for (const entry of ["other", "other:ro", "other:rw"]) {
    it(`accepts the service of this file ${JSON.stringify(entry)}`, () => {
      expect(volumesFromRefusals(svc([entry]))).toEqual([]);
    });
  }

  it("a service that refers to itself is accepted (compose rejects the cycle, nothing is mounted)", () => {
    expect(volumesFromRefusals(svc(["db"]))).toEqual([]);
  });

  it("names the service and the entry", () => {
    expect(volumesFromRefusals(svc(["container:helper"]))[0]).toContain("db");
    expect(volumesFromRefusals(svc(["container:helper"]))[0]).toContain("container:helper");
  });

  it("one refusal per bad entry, good ones beside it do not hide it", () => {
    expect(volumesFromRefusals(svc(["other", "container:a", "ghost"])).length).toBe(2);
  });

  it("every service is looked at, not only the first", () => {
    const config = svc(["other"], { third: { image: "alpine", volumes_from: ["container:x"] } });
    const out = volumesFromRefusals(config);
    expect(out.length).toBe(1);
    expect(out[0]).toContain("third");
  });

  for (const [label, value] of [
    ["a string", "container:helper"],
    ["an object", { container: "helper" }],
    ["a number", 1],
    ["null", null],
  ] as Array<[string, unknown]>) {
    it(`refuses volumes_from that is ${label}`, () => {
      expect(volumesFromRefusals(svc(value)).length).toBe(1);
    });
  }

  for (const [label, value] of [
    ["a number", 1],
    ["null", null],
    ["an object", { a: 1 }],
    ["an array", ["x"]],
  ] as Array<[string, unknown]>) {
    it(`refuses an entry that is ${label}`, () => {
      expect(volumesFromRefusals(svc([value])).length).toBe(1);
    });
  }

  it("no volumes_from key, an empty list, and no services are fine", () => {
    expect(volumesFromRefusals({ services: { db: { image: "alpine" } } })).toEqual([]);
    expect(volumesFromRefusals(svc([]))).toEqual([]);
    expect(volumesFromRefusals({})).toEqual([]);
    expect(volumesFromRefusals(null)).toEqual([]);
    expect(volumesFromRefusals({ services: { db: null } })).toEqual([]);
  });
});

describe("launchers: the same-path data bind is :rslave (a host mount made after start reaches the panel)", () => {
  const rslave = (file: string, re: RegExp) => {
    const lines = readFileSync(file, "utf8").split("\n").filter((l) => re.test(l));
    expect(lines.length, `${file} has a same-path data bind`).toBeGreaterThan(0);
    for (const l of lines) expect(l, file).toMatch(/:rslave\b/);
  };
  it("install.sh", () => rslave("install.sh", /\$\{DATA_PATH\}:\$\{DATA_PATH\}/));
  it("scripts/smt", () => rslave("scripts/smt", /"\$\{DATA_PATH\}:\$\{DATA_PATH\}/));
  it("docs/TESTING.md", () => rslave("docs/TESTING.md", /\$\{DATA_PATH\}:\$\{DATA_PATH\}/));
  it("docker-compose.yml", () => rslave("docker-compose.yml", /^\s*- \/data:\/data/));
  it("deploy/coolify", () => rslave("deploy/coolify/supabase-multitenant.yml", /^\s*- \/data:\/data/));
  it("README example", () => rslave("README.md", /-v \/etc\/supabase-multitenant:\/etc\/supabase-multitenant/));
  it("README names the rslave rule and the shared-mount requirement", () => {
    const r = readFileSync("README.md", "utf8");
    expect(r).toContain("rslave");
    expect(r).toMatch(/is not a shared or slave mount/i);
  });
});

describe("every same-path data bind, found per file rather than by one spelling (round 20)", () => {
  // a data bind is `<p>:<p>` where both sides are the same path or the same ${VAR}, as -v or a compose list entry
  const SAME = /(?:^\s*-v\s+|^\s*-\s+)"?([^\s":]*\/[^\s":]*|\$\{[A-Z_]+\}):\1(?::[a-z,]+)?"?/;
  const files = ["install.sh", "scripts/smt", "docs/TESTING.md", "docker-compose.yml", "deploy/coolify/supabase-multitenant.yml", "README.md"];
  for (const f of files) {
    it(`${f}: every same-path bind except the docker socket carries :rslave`, () => {
      const hits = readFileSync(f, "utf8").split("\n").map((l) => ({ l, m: SAME.exec(l) })).filter((x) => x.m && !x.m[1].includes("docker.sock") && !x.m[1].startsWith("/var/run"));
      expect(hits.length, f).toBeGreaterThan(0);
      for (const h of hits) expect(h.l, f).toMatch(/:rslave\b/);
    });
  }
  it("the Coolify metadata compose decodes to the YAML byte for byte", () => {
    const meta = JSON.parse(readFileSync("deploy/coolify/metadata.json", "utf8")) as { compose: string };
    const decoded = Buffer.from(meta.compose, "base64").toString("utf8");
    expect(decoded).toBe(readFileSync("deploy/coolify/supabase-multitenant.yml", "utf8"));
    expect(decoded).toMatch(/- \/data:\/data:rslave/);
  });
  it("README tells users to make the mount point named by Docker shared, and to persist it", () => {
    const r = readFileSync("README.md", "utf8");
    expect(r).toMatch(/is mounted on/);
    expect(r).toMatch(/not mount point/);
    expect(r).toMatch(/fstab/);
    expect(r).not.toMatch(/make-rshared <dir>` once/);
  });
});
