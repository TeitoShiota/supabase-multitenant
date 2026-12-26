import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  assertComposeBinds,
  bindEntriesFromConfig,
  mergeEntries,
  unknownMountTypes,
  unknownVolumeDrivers,
  volumeBind,
  volumeStateChecks,
} from "@/lib/compose-binds";
import {
  DataPathError,
  dockerVolumeInspect,
  type GuardDeps,
  type HostSees,
  type InspectedVolume,
} from "@/lib/data-path-guard";

/**
 * Class: what the daemon will actually mount for each resolved-config entry (recursion, the state of an
 * existing named volume, the mount types and drivers the check knows). Security decisions over a set
 * allow only known members: an unknown one is refused.
 */

describe("volumeBind: the allowed set of `o` tokens, recursion by the rbind token", () => {
  const cases: Array<[string, boolean | null]> = [
    ["bind", false],
    ["ro,bind", false],
    ["bind,ro", false],
    ["ro,bind,nosuid", false],
    [" bind", false],
    ["rbind", true],
    ["rbind,ro", true],
    ["ro,rbind", true],
    ["ro, rbind", true],
    ["bind,rbind", true],
    ["", null],
    ["ro", null],
    ["bindx", null],
    ["rbinds", null],
    ["nobind", null],
    ["BIND", null],
  ];
  for (const [o, recursive] of cases) {
    it(`o=${JSON.stringify(o)} -> ${recursive === null ? "not a bind" : recursive ? "recursive bind" : "non-recursive bind"}`, () => {
      const got = volumeBind({ o, device: "/d" });
      expect(got === null ? null : got.recursive).toBe(recursive);
    });
  }
  it("not a record, no device, no o, non-string values: null, no throw", () => {
    for (const v of [
      undefined,
      null,
      "bind",
      5,
      [],
      {},
      { o: "bind" },
      { device: "/d" },
      { o: ["bind"], device: "/d" },
      { o: "bind", device: 5 },
    ]) {
      expect(volumeBind(v)).toBeNull();
    }
  });
});

describe("bindEntriesFromConfig: service bind recursion, an allow-list of the recursive values", () => {
  const entryFor = (bind: unknown) =>
    bindEntriesFromConfig({
      services: {
        s: {
          volumes: [
            {
              type: "bind",
              source: "/a",
              ...(bind === "omit" ? {} : { bind }),
            },
          ],
        },
      },
    });
  for (const [bind, recursive] of [
    ["omit", true],
    [{}, true],
    [{ recursive: "enabled" }, true],
    [{ recursive: "readonly" }, true],
    [{ recursive: "writable" }, true],
    [{ recursive: "disabled" }, false],
    [{ recursive: "Disabled" }, false],
    [{ recursive: "something-new" }, false],
    [{ recursive: false }, false],
    [{ recursive: 0 }, false],
    [{ recursive: null }, false],
  ] as Array<[unknown, boolean]>) {
    it(`bind=${JSON.stringify(bind)} -> recursive ${recursive}`, () => {
      expect(entryFor(bind)).toEqual([{ source: "/a", recursive }]);
    });
  }
  it("configs and secrets files are plain bind entries", () => {
    expect(
      bindEntriesFromConfig({
        configs: { c: { file: "/c" } },
        secrets: { s: { file: "/s" } },
      }),
    ).toEqual([
      { source: "/c", recursive: true },
      { source: "/s", recursive: true },
    ]);
  });
  it("the same source named twice: the non-recursive reading wins, in either order", () => {
    expect(
      mergeEntries([
        { source: "/a", recursive: true },
        { source: "/a", recursive: false },
      ]),
    ).toEqual([{ source: "/a", recursive: false }]);
    expect(
      mergeEntries([
        { source: "/a", recursive: false },
        { source: "/a", recursive: true },
      ]),
    ).toEqual([{ source: "/a", recursive: false }]);
  });
});

describe("unknown mount types and volume drivers are refused, not skipped", () => {
  it("known types pass", () => {
    const volumes = ["bind", "volume", "tmpfs", "image", "npipe"].map(
      (type) => ({ type }),
    );
    expect(unknownMountTypes({ services: { s: { volumes } } })).toEqual([]);
  });
  for (const type of ["cluster", "BIND", "", 5, undefined, null]) {
    it(`type ${JSON.stringify(type)} is reported`, () => {
      expect(
        unknownMountTypes({ services: { s: { volumes: [{ type }] } } }),
      ).toHaveLength(1);
    });
  }
  it("a mount that is not an object is reported", () => {
    expect(
      unknownMountTypes({ services: { s: { volumes: ["/a:/b"] } } }),
    ).toHaveLength(1);
  });
  const used = {
    services: { s: { volumes: [{ type: "volume", source: "v" }] } },
  };
  it("driver local, none or empty pass", () => {
    for (const driver of ["local", undefined, "", null]) {
      expect(
        unknownVolumeDrivers({ ...used, volumes: { v: { driver } } }),
      ).toEqual([]);
    }
  });
  for (const driver of ["rexray/ebs", "LOCAL", "local ", 5]) {
    it(`driver ${JSON.stringify(driver)} on a used volume is reported`, () => {
      expect(
        unknownVolumeDrivers({ ...used, volumes: { v: { driver } } }),
      ).toHaveLength(1);
    });
  }
  it("an unused volume with a foreign driver is not mounted by anyone", () => {
    expect(
      unknownVolumeDrivers({
        ...used,
        volumes: { v: {}, other: { driver: "rexray/ebs" } },
      }),
    ).toEqual([]);
  });
});

describe("volumeStateChecks: an existing volume wins over the file", () => {
  const config = (
    volume: Record<string, unknown>,
    extra: Record<string, unknown> = {},
  ) => ({
    services: {
      db: { volumes: [{ type: "volume", source: "pgdata", target: "/x" }] },
    },
    volumes: { pgdata: { name: "p_pgdata", ...volume } },
    ...extra,
  });
  const declared = {
    driver_opts: { type: "none", o: "bind", device: "/data/pg" },
  };
  const inspectWith = (v: InspectedVolume | null) => async () => v;

  it("not there yet: the configuration governs, nothing added, nothing refused", async () => {
    expect(
      await volumeStateChecks(config(declared), inspectWith(null)),
    ).toEqual({ entries: [], refusals: [] });
  });
  it("exists with the same device: probed through its own entry (recursion from the daemon record)", async () => {
    const r = await volumeStateChecks(
      config(declared),
      inspectWith({
        Driver: "local",
        Options: { type: "none", o: "rbind", device: "/data/pg" },
      }),
    );
    expect(r).toEqual({
      entries: [{ source: "/data/pg", recursive: true }],
      refusals: [],
    });
  });
  it("exists with another device: refused naming both", async () => {
    const r = await volumeStateChecks(
      config(declared),
      inspectWith({
        Driver: "local",
        Options: { type: "none", o: "bind", device: "/old/pg" },
      }),
    );
    expect(r.refusals).toHaveLength(1);
    expect(r.refusals[0]).toContain("/old/pg");
    expect(r.refusals[0]).toContain("/data/pg");
  });
  it("exists with another device spelled with a trailing slash or dots: same directory, not refused", async () => {
    const r = await volumeStateChecks(
      config(declared),
      inspectWith({
        Driver: "local",
        Options: { o: "bind", device: "/data/x/../pg/" },
      }),
    );
    expect(r.refusals).toEqual([]);
  });
  it("exists as a plain volume while the file declares a bind: refused", async () => {
    for (const Options of [null, {}, undefined]) {
      const r = await volumeStateChecks(
        config(declared),
        inspectWith({ Driver: "local", Options }),
      );
      expect(r.refusals).toHaveLength(1);
    }
  });
  it("exists with a foreign driver while the file declares a bind: refused", async () => {
    const r = await volumeStateChecks(
      config(declared),
      inspectWith({
        Driver: "rexray/ebs",
        Options: { o: "bind", device: "/data/pg" },
      }),
    );
    expect(r.refusals).toHaveLength(1);
  });
  it("exists with no Driver field: the local driver is not assumed, refused when a bind is declared", async () => {
    const r = await volumeStateChecks(
      config(declared),
      inspectWith({ Options: { o: "bind", device: "/data/pg" } }),
    );
    expect(r.refusals).toHaveLength(1);
  });
  it("declared plain, but the existing volume is a bind of a host dir: that dir is checked", async () => {
    const r = await volumeStateChecks(
      config({}),
      inspectWith({
        Driver: "local",
        Options: { o: "bind", device: "/old/pg" },
      }),
    );
    expect(r).toEqual({
      entries: [{ source: "/old/pg", recursive: false }],
      refusals: [],
    });
  });
  it("external volume (no driver_opts in the file) that is a bind: checked", async () => {
    const r = await volumeStateChecks(
      config({ external: true }),
      inspectWith({
        Driver: "local",
        Options: { o: "rbind", device: "/data/pg" },
      }),
    );
    expect(r.entries).toEqual([{ source: "/data/pg", recursive: true }]);
  });
  it("exists as a plain volume and declared plain: nothing", async () => {
    expect(
      await volumeStateChecks(
        config({}),
        inspectWith({ Driver: "local", Options: null }),
      ),
    ).toEqual({ entries: [], refusals: [] });
  });
  it('the daemon cannot be read: refused, never "probably fine"', async () => {
    const r = await volumeStateChecks(config(declared), async () => {
      throw new Error("boom");
    });
    expect(r.refusals).toHaveLength(1);
    expect(r.refusals[0]).toContain("boom");
  });
  it("a volume without a name in the resolved config is refused", async () => {
    const r = await volumeStateChecks(
      { ...config({}), volumes: { pgdata: {} } },
      inspectWith(null),
    );
    expect(r.refusals).toHaveLength(1);
  });
  it("only volumes a service mounts are asked about", async () => {
    const asked: string[] = [];
    await volumeStateChecks(
      {
        ...config({}),
        volumes: { pgdata: { name: "a" }, unused: { name: "b" } },
      },
      async (n) => {
        asked.push(n);
        return null;
      },
    );
    expect(asked).toEqual(["a"]);
  });
  it("no inspector: nothing asked, nothing refused", async () => {
    expect(await volumeStateChecks(config(declared), undefined)).toEqual({
      entries: [],
      refusals: [],
    });
  });
  it("more than 64 used volumes: refused", async () => {
    const names = Array.from({ length: 65 }, (_, i) => `v${i}`);
    const big = {
      services: {
        s: { volumes: names.map((source) => ({ type: "volume", source })) },
      },
      volumes: Object.fromEntries(names.map((n) => [n, { name: n }])),
    };
    expect(
      (await volumeStateChecks(big, inspectWith(null))).refusals,
    ).toHaveLength(1);
  });
});

describe("assertComposeBinds: whole path with a mocked daemon", () => {
  let root: string;
  let data: string;
  let dockerDir: string;
  const ENV = {} as NodeJS.ProcessEnv;
  const pg = () => path.join(dockerDir, "volumes", "pg");

  const mountinfo = (extra: string[] = []) =>
    [
      `1 0 8:1 / / rw,relatime - overlay overlay rw`,
      `3 1 8:1 ${data} ${data} rw,relatime - ext4 /dev/sda1 rw`,
      ...extra.map(
        (p, i) => `${10 + i} 3 0:9${i} / ${p} rw,relatime - tmpfs tmpfs rw`,
      ),
    ].join("\n") + "\n";
  const guard = (
    over: Partial<GuardDeps> & {
      sees?: (dir: string) => HostSees;
      mounts?: string;
    } = {},
  ): GuardDeps => ({
    env: { SUPABASE_MULTITENANT_MODE: "production", DATA_PATH: data },
    exists: (p) => p === "/.dockerenv",
    readFile: (p) =>
      p === "/proc/self/mountinfo" ? (over.mounts ?? mountinfo()) : "",
    hostSees: async (dir) => (over.sees ? over.sees(dir) : "yes"),
    ...(over.inspectVolume ? { inspectVolume: over.inspectVolume } : {}),
  });
  const volConfig = (driver_opts?: Record<string, unknown>) =>
    JSON.stringify({
      services: {
        db: { volumes: [{ type: "volume", source: "pgdata", target: "/x" }] },
      },
      volumes: {
        pgdata: { name: "x_pgdata", ...(driver_opts ? { driver_opts } : {}) },
      },
    });
  const run = (config: string, g: GuardDeps) =>
    assertComposeBinds(dockerDir, ENV, {
      run: async () => config,
      guard: g,
      warn: () => undefined,
    });

  beforeEach(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "smt-r18c-")));
    data = path.join(root, "data");
    dockerDir = path.join(data, "projects", "acme", "docker");
    fs.mkdirSync(path.join(pg(), "sub"), { recursive: true });
  });
  afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

  it("V1 a stale volume pointing at a dir the host does not see is refused (config says the data dir)", async () => {
    const hostOnly = path.join(data, "hostonly");
    fs.mkdirSync(hostOnly);
    const g = guard({
      sees: (dir) => (dir.startsWith(hostOnly) ? "no" : "yes"),
      inspectVolume: async () => ({
        Driver: "local",
        Options: { type: "none", o: "bind", device: hostOnly },
      }),
    });
    await expect(
      run(volConfig({ type: "none", o: "bind", device: pg() }), g),
    ).rejects.toBeInstanceOf(DataPathError);
  });
  it("V2 a pre-created plain-config volume that is a bind of a host-only dir is refused", async () => {
    const hostOnly = path.join(data, "hostonly");
    fs.mkdirSync(hostOnly);
    const g = guard({
      sees: (dir) => (dir.startsWith(hostOnly) ? "no" : "yes"),
      inspectVolume: async () => ({
        Driver: "local",
        Options: { o: "bind", device: hostOnly },
      }),
    });
    await expect(run(volConfig(), g)).rejects.toBeInstanceOf(DataPathError);
  });
  it("V3 an existing volume that is a non-recursive bind with a mount below it is refused", async () => {
    const g = guard({
      mounts: mountinfo([path.join(pg(), "sub")]),
      inspectVolume: async () => ({
        Driver: "local",
        Options: { o: "bind", device: pg() },
      }),
    });
    await expect(run(volConfig(), g)).rejects.toBeInstanceOf(DataPathError);
  });
  it("V4 the same existing volume as an rbind with a mount below passes", async () => {
    const g = guard({
      mounts: mountinfo([path.join(pg(), "sub")]),
      inspectVolume: async () => ({
        Driver: "local",
        Options: { o: "rbind", device: pg() },
      }),
    });
    await expect(run(volConfig(), g)).resolves.toBeUndefined();
  });
  it("V5 control: the volume does not exist yet, the declared bind is fine", async () => {
    const g = guard({ inspectVolume: async () => null });
    await expect(
      run(volConfig({ type: "none", o: "bind", device: pg() }), g),
    ).resolves.toBeUndefined();
  });
  it("V6 the daemon cannot answer about the volume: refused", async () => {
    const g = guard({
      inspectVolume: async () => {
        throw new Error("socket hang up");
      },
    });
    await expect(
      run(volConfig({ type: "none", o: "bind", device: pg() }), g),
    ).rejects.toBeInstanceOf(DataPathError);
  });
  it("V7 a mount type this check does not know is refused", async () => {
    const config = JSON.stringify({
      services: {
        db: { volumes: [{ type: "cluster", source: "/x", target: "/y" }] },
      },
    });
    await expect(run(config, guard())).rejects.toBeInstanceOf(DataPathError);
  });
  it("V8 a used volume with a plugin driver is refused", async () => {
    const config = JSON.stringify({
      services: {
        db: { volumes: [{ type: "volume", source: "v", target: "/y" }] },
      },
      volumes: { v: { name: "x_v", driver: "rexray/ebs" } },
    });
    await expect(
      run(config, guard({ inspectVolume: async () => null })),
    ).rejects.toBeInstanceOf(DataPathError);
  });
  it("V9 service bind recursive=disabled with a mount below the source is refused; the same bind recursive passes", async () => {
    const config = (bind?: Record<string, unknown>) =>
      JSON.stringify({
        services: {
          db: {
            volumes: [
              {
                type: "bind",
                source: pg(),
                target: "/y",
                ...(bind ? { bind } : {}),
              },
            ],
          },
        },
      });
    const g = guard({ mounts: mountinfo([path.join(pg(), "sub")]) });
    await expect(
      run(config({ recursive: "disabled" }), g),
    ).rejects.toBeInstanceOf(DataPathError);
    await expect(
      run(config({ recursive: "something-new" }), g),
    ).rejects.toBeInstanceOf(DataPathError);
    await expect(run(config(), g)).resolves.toBeUndefined();
  });
  it("V10 one source bound both recursively and non-recursively: the non-recursive reading governs", async () => {
    const config = JSON.stringify({
      services: {
        a: { volumes: [{ type: "bind", source: pg(), target: "/y" }] },
        b: {
          volumes: [
            {
              type: "bind",
              source: pg(),
              target: "/y",
              bind: { recursive: "disabled" },
            },
          ],
        },
      },
    });
    await expect(
      run(config, guard({ mounts: mountinfo([path.join(pg(), "sub")]) })),
    ).rejects.toBeInstanceOf(DataPathError);
  });
});

describe("dockerVolumeInspect: the real client against a mocked socket", () => {
  let dir: string;
  let sock: string;
  let server: http.Server;
  let handler: (req: http.IncomingMessage, res: http.ServerResponse) => void;
  const urls: string[] = [];

  beforeEach(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "smt-r18v-"));
    sock = path.join(dir, "docker.sock");
    urls.length = 0;
    server = http.createServer((req, res) => {
      urls.push(`${req.method} ${req.url}`);
      handler(req, res);
    });
    await new Promise<void>((r) => server.listen(sock, r));
  });
  afterEach(async () => {
    await new Promise<void>((r) => server.close(() => r()));
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const answer =
    (status: number, body: string) =>
    (_req: http.IncomingMessage, res: http.ServerResponse) => {
      res.statusCode = status;
      res.end(body);
    };

  it("200 returns the record, 404 returns null", async () => {
    handler = answer(
      200,
      JSON.stringify({
        Name: "v",
        Driver: "local",
        Options: { o: "bind", device: "/d" },
      }),
    );
    expect(
      await dockerVolumeInspect({ socketPath: sock })("x_v"),
    ).toMatchObject({ Driver: "local" });
    expect(urls).toEqual(["GET /volumes/x_v"]);
    handler = answer(404, '{"message":"no such volume"}');
    expect(await dockerVolumeInspect({ socketPath: sock })("x_v")).toBeNull();
  });
  it("500, a non-JSON body and a non-object body reject", async () => {
    handler = answer(500, "{}");
    await expect(
      dockerVolumeInspect({ socketPath: sock })("x_v"),
    ).rejects.toThrow(/500/);
    handler = answer(200, "not json");
    await expect(
      dockerVolumeInspect({ socketPath: sock })("x_v"),
    ).rejects.toThrow(/JSON/);
    handler = answer(200, "[1]");
    await expect(
      dockerVolumeInspect({ socketPath: sock })("x_v"),
    ).rejects.toThrow(/not a volume/);
  });
  it("a name that is not a Docker volume name never reaches the URL", async () => {
    handler = answer(200, "{}");
    for (const name of [
      "",
      "../containers/json",
      "a/b",
      "a?b",
      "a b",
      "-a",
      "a\nb",
      "x".repeat(300),
    ]) {
      await expect(
        dockerVolumeInspect({ socketPath: sock })(name),
      ).rejects.toThrow(/not a volume name/);
    }
    expect(urls).toEqual([]);
  });
});
