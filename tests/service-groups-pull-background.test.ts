import { promisify } from "node:util";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/**
 * "The download continues in the background" has to be true. `exec` kills compose when its timeout
 * fires, and that cancels the pull, so the pull must not be tied to the caller's wait: the wait gives
 * up, the pull keeps running, and a retry joins it instead of starting the download again.
 */

const mocks = vi.hoisted(() => ({
  calls: [] as Array<{ args: string; timeout: number }>,
  /** Resolvers for pulls that are still "downloading". */
  pending: [] as Array<{ resolve: () => void; reject: (e: Error) => void }>,
  hang: true,
}));

vi.mock("@/lib/compose-env", () => ({ composeEnv: async () => ({}) }));

vi.mock("node:child_process", async () => {
  const exec = ((cmd: string, opts: unknown, cb: (...a: unknown[]) => void) => {
    cb(new Error("promisified exec only"));
  }) as unknown as typeof import("node:child_process").exec;
  (exec as unknown as Record<symbol, unknown>)[promisify.custom] = async (
    cmd: string,
    opts: { timeout: number },
  ) => {
    const args = cmd.replace(/^docker compose /, "");
    mocks.calls.push({ args, timeout: opts.timeout });
    if (args.startsWith("config"))
      return { stdout: "db\nauth\nrest\nstorage\nimgproxy\n", stderr: "" };
    if (args.startsWith("pull") && mocks.hang) {
      await new Promise<void>((resolve, reject) =>
        mocks.pending.push({ resolve, reject }),
      );
    }
    return { stdout: "", stderr: "" };
  };
  return { exec };
});

import { STUDIO_PULL_WAIT_MS, applyServiceGroups } from "@/lib/service-groups";

const verbs = () => mocks.calls.map((c) => c.args.split(" ")[0]);
const count = (verb: string) => verbs().filter((v) => v === verb).length;
const MSG =
  "timed out while downloading images for db, auth, rest, storage, imgproxy; try again, the download continues in the background";

beforeEach(() => {
  vi.useFakeTimers();
  mocks.calls.length = 0;
  mocks.pending.length = 0;
  mocks.hang = true;
  delete process.env.SMT_PULL_TIMEOUT_MS;
});

afterEach(async () => {
  // Let any pull still pending finish so its module-level entry is cleared for the next test.
  for (const p of mocks.pending.splice(0)) p.resolve();
  await vi.runAllTimersAsync();
  vi.useRealTimers();
});

describe("the download continues in the background", () => {
  it("gives up waiting at SMT_PULL_TIMEOUT_MS with the card message, but does not end the pull", async () => {
    process.env.SMT_PULL_TIMEOUT_MS = "30000";
    const result = applyServiceGroups({
      projectDir: "/p/a",
      groups: ["core", "storage"],
    }).catch((e) => e);
    await vi.advanceTimersByTimeAsync(30_000);
    const err = await result;
    expect(err.message).toBe(MSG);
    expect(err.timedOut).toBe(true);
    // The pull is still running: nobody killed it, nobody resolved it, and up -d never ran.
    expect(mocks.pending).toHaveLength(1);
    expect(verbs()).not.toContain("up");
  });

  it("does not wait before the wait has run out", async () => {
    process.env.SMT_PULL_TIMEOUT_MS = "30000";
    let settled = false;
    applyServiceGroups({
      projectDir: "/p/b",
      groups: ["core", "storage"],
    }).then(
      () => (settled = true),
      () => (settled = true),
    );
    await vi.advanceTimersByTimeAsync(29_999);
    expect(settled).toBe(false);
  });

  it("a retry joins the running pull instead of starting a second download", async () => {
    process.env.SMT_PULL_TIMEOUT_MS = "1000";
    const first = applyServiceGroups({
      projectDir: "/p/c",
      groups: ["core", "storage"],
    }).catch((e) => e);
    await vi.advanceTimersByTimeAsync(1000);
    expect((await first).timedOut).toBe(true);

    process.env.SMT_PULL_TIMEOUT_MS = "600000";
    const retry = applyServiceGroups({
      projectDir: "/p/c",
      groups: ["core", "storage"],
    });
    await vi.advanceTimersByTimeAsync(10);
    expect(count("pull")).toBe(1); // joined, not restarted
    // The download finishes: the retry carries on to up -d and succeeds.
    mocks.pending[0].resolve();
    const out = await retry;
    expect(out.started).toEqual(["db", "auth", "rest", "storage", "imgproxy"]);
    expect(count("pull")).toBe(1);
    expect(count("up")).toBe(1);
  });

  it("two concurrent callers share one pull", async () => {
    const a = applyServiceGroups({
      projectDir: "/p/d",
      groups: ["core", "storage"],
    });
    const b = applyServiceGroups({
      projectDir: "/p/d",
      groups: ["core", "storage"],
    });
    await vi.advanceTimersByTimeAsync(10);
    expect(count("pull")).toBe(1);
    mocks.pending[0].resolve();
    await Promise.all([a, b]);
  });

  it("another project is not blocked by, and does not join, a running pull", async () => {
    applyServiceGroups({
      projectDir: "/p/e1",
      groups: ["core", "storage"],
    }).catch(() => undefined);
    applyServiceGroups({
      projectDir: "/p/e2",
      groups: ["core", "storage"],
    }).catch(() => undefined);
    await vi.advanceTimersByTimeAsync(10);
    expect(count("pull")).toBe(2);
  });

  it("after the pull ends, the next call pulls again (finished entries do not linger)", async () => {
    mocks.hang = false;
    await applyServiceGroups({
      projectDir: "/p/f",
      groups: ["core", "storage"],
    });
    await applyServiceGroups({
      projectDir: "/p/f",
      groups: ["core", "storage"],
    });
    expect(count("pull")).toBe(2);
  });

  it("a pull that fails after the caller gave up is not an unhandled rejection, and the retry sees the failure", async () => {
    const unhandled = vi.fn();
    process.on("unhandledRejection", unhandled);
    try {
      process.env.SMT_PULL_TIMEOUT_MS = "1000";
      const first = applyServiceGroups({
        projectDir: "/p/g",
        groups: ["core", "storage"],
      }).catch((e) => e);
      await vi.advanceTimersByTimeAsync(1000);
      expect((await first).timedOut).toBe(true);

      mocks.pending[0].reject(
        Object.assign(
          new Error("Command failed: docker compose pull\nauth Error denied"),
          { code: 1 },
        ),
      );
      await vi.advanceTimersByTimeAsync(10);
      await vi.runAllTicks();
      expect(unhandled).not.toHaveBeenCalled();

      // The failed entry is gone: the next call starts a fresh pull.
      mocks.hang = false;
      await applyServiceGroups({
        projectDir: "/p/g",
        groups: ["core", "storage"],
      });
      expect(count("pull")).toBe(2);
    } finally {
      process.off("unhandledRejection", unhandled);
    }
  });

  it("a caller who joined a pull that then fails gets that failure, cleaned of progress lines", async () => {
    const run = applyServiceGroups({
      projectDir: "/p/h",
      groups: ["core", "storage"],
    }).catch((e) => e);
    await vi.advanceTimersByTimeAsync(10);
    mocks.pending[0].reject(
      Object.assign(
        new Error(
          "Command failed: docker compose pull\n db Pulling \nauth Error denied\n db  Interrupted",
        ),
        {
          code: 1,
        },
      ),
    );
    const err = await run;
    expect(err.timedOut).toBe(false);
    expect(err.message).toMatch(/auth Error denied/);
    expect(err.message).not.toMatch(/Pulling|Interrupted/);
  });
});

describe("bounded wait for interactive callers (Studio routes)", () => {
  it("pullWaitMs bounds this caller below SMT_PULL_TIMEOUT_MS", async () => {
    const result = applyServiceGroups({
      projectDir: "/p/i",
      groups: ["core", "storage"],
      pullWaitMs: STUDIO_PULL_WAIT_MS,
    }).catch((e) => e);
    await vi.advanceTimersByTimeAsync(STUDIO_PULL_WAIT_MS);
    const err = await result;
    expect(err.message).toBe(MSG);
    expect(mocks.pending).toHaveLength(1);
  });

  it("the Studio wait is well under the 15 minute pull timeout", () => {
    expect(STUDIO_PULL_WAIT_MS).toBeLessThanOrEqual(60_000);
  });

  it("a second Studio page load joins the download the first one left running", async () => {
    const first = applyServiceGroups({
      projectDir: "/p/j",
      groups: ["core", "storage"],
      pullWaitMs: 1000,
    }).catch((e) => e);
    await vi.advanceTimersByTimeAsync(1000);
    await first;
    const second = applyServiceGroups({
      projectDir: "/p/j",
      groups: ["core", "storage"],
      pullWaitMs: 1000,
    }).catch((e) => e);
    await vi.advanceTimersByTimeAsync(10);
    expect(count("pull")).toBe(1);
    mocks.pending[0].resolve();
    await vi.advanceTimersByTimeAsync(10);
    expect((await second).started).toBeDefined();
  });
});

describe("the Studio routes pass the bounded wait", () => {
  it.each(["src/app/gateway/studio/[slug]/[[...rest]]/route.ts"])(
    "%s sets pullWaitMs on both applyServiceGroups calls",
    async (file) => {
      const { readFileSync } =
        await vi.importActual<typeof import("node:fs")>("node:fs");
      const src = readFileSync(file, "utf8");
      const calls = src.match(/applyServiceGroups\(\{[^}]*\}\)/g) ?? [];
      expect(calls).toHaveLength(2);
      for (const c of calls)
        expect(c).toMatch(/pullWaitMs: STUDIO_PULL_WAIT_MS/);
    },
  );
});
