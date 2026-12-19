import { afterEach, describe, expect, it } from "bun:test";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createPlugin, type SessionProvider } from "../src/index.js";

describe("BOFF-25788: zellij secure environment injection", () => {
  const originalSpawn = Bun.spawn;
  const originalSpawnSync = Bun.spawnSync;

  afterEach(() => {
    Bun.spawn = originalSpawn;
    Bun.spawnSync = originalSpawnSync;
  });

  it("passes env via OS process env to zellij and ttyd, never calls write-chars export, and never persists metadata", async () => {
    const persisted = new Map<string, string>();
    const logs: unknown[] = [];
    const spawnCalls: Array<{
      cmd: string[];
      env?: Record<string, string>;
    }> = [];
    const spawnSyncCalls: string[][] = [];

    const fakeBinDir = mkdtempSync(join(tmpdir(), "fake-zellij-"));
    for (const bin of ["zellij", "ttyd"]) {
      const p = join(fakeBinDir, bin);
      writeFileSync(p, "#!/bin/sh\nexit 0\n");
      chmodSync(p, 0o755);
    }
    const origPath = process.env.PATH;
    process.env.PATH = `${fakeBinDir}:${origPath ?? ""}`;

    let registeredProvider: SessionProvider | null = null;
    const plugin = createPlugin({} as never);

    Bun.spawnSync = ((cmd: string[]) => {
      spawnSyncCalls.push(cmd);
      if (cmd.includes("list-sessions")) {
        return {
          exitCode: 0,
          stdout: Buffer.from("vibe-zelenv01 [Created 1s ago]\n"),
          stderr: Buffer.from(""),
        } as ReturnType<typeof Bun.spawnSync>;
      }
      return {
        exitCode: 0,
        stdout: Buffer.from("zellij 0.40.0\n"),
        stderr: Buffer.from(""),
      } as ReturnType<typeof Bun.spawnSync>;
    }) as typeof Bun.spawnSync;

    const dummyChild = originalSpawn(["sleep", "10"], {
      stdin: "ignore",
      stdout: "ignore",
      stderr: "ignore",
    });
    Bun.spawn = ((cmd: string[], opts?: { env?: Record<string, string> }) => {
      spawnCalls.push({ cmd, env: opts?.env });
      return {
        pid: dummyChild.pid,
        exitCode: null,
        stderr: undefined,
      } as unknown as ReturnType<typeof Bun.spawn>;
    }) as typeof Bun.spawn;

    try {
      await plugin.onServerStart?.(
        {} as never,
        {
          serviceRegistry: {
            registerProvider: (
              _type: string,
              provider: SessionProvider,
              _name: string,
            ) => {
              registeredProvider = provider;
            },
            unregisterProvider: () => undefined,
          },
          logger: {
            debug: (...a: unknown[]) => logs.push(a),
            info: (...a: unknown[]) => logs.push(a),
            warn: (...a: unknown[]) => logs.push(a),
            error: (...a: unknown[]) => logs.push(a),
          },
          storage: {
            async get<T>(ns: string, key: string): Promise<T | null> {
              const raw = persisted.get(`${ns}:${key}`);
              return raw ? (JSON.parse(raw) as T) : null;
            },
            async set<T>(ns: string, key: string, value: T): Promise<void> {
              persisted.set(`${ns}:${key}`, JSON.stringify(value));
            },
            async delete(ns: string, key: string): Promise<boolean> {
              return persisted.delete(`${ns}:${key}`);
            },
          },
        } as never,
      );

      expect(registeredProvider).not.toBeNull();
      spawnCalls.length = 0;
      spawnSyncCalls.length = 0;

      const secretVal = ["zel", "secret", "tok", "321"].join("-");
      const info = await registeredProvider!.create({
        id: "zelenv01",
        name: "zellij-env-test",
        environment: {
          ZELLIJ_TEST_SECRET: secretVal,
          MODE: "test",
        },
      });

      // Zellij spawn must receive secret in OS env, never in argv
      expect(spawnCalls.length).toBeGreaterThanOrEqual(1);
      expect(spawnCalls[0]?.cmd.join(" ")).not.toContain(secretVal);
      expect(spawnCalls[0]?.env?.ZELLIJ_TEST_SECRET).toBe(secretVal);
      expect(spawnCalls[0]?.env?.MODE).toBe("test");

      // NEVER invoke write-chars with export or secret value
      for (const cmd of spawnSyncCalls) {
        expect(cmd.join(" ")).not.toContain(secretVal);
        expect(cmd.join(" ")).not.toContain("export ");
      }

      // Returned info, storage, and logs must NEVER contain secret
      expect(JSON.stringify(info)).not.toContain(secretVal);
      expect(info.metadata).not.toHaveProperty("environment");
      expect([...persisted.values()].join("\n")).not.toContain(secretVal);
      expect(JSON.stringify(logs)).not.toContain(secretVal);

      // startTerminal also forwards env via OS env (not argv)
      await registeredProvider!.startTerminal("zelenv01", 19885);
      const ttydCall = spawnCalls[spawnCalls.length - 1];
      expect(ttydCall?.cmd.join(" ")).not.toContain(secretVal);
      expect(ttydCall?.env?.ZELLIJ_TEST_SECRET).toBe(secretVal);
    } finally {
      process.env.PATH = origPath;
      dummyChild.kill();
      if (registeredProvider) {
        (
          registeredProvider as unknown as { ttydPids: Map<string, number> }
        ).ttydPids.clear();
      }
      rmSync(fakeBinDir, { recursive: true, force: true });
    }
  });

  it("rejects blocked keys and NUL bytes before spawning zellij", async () => {
    let registeredProvider: SessionProvider | null = null;
    const plugin = createPlugin({} as never);
    Bun.spawnSync = (() =>
      ({
        exitCode: 0,
        stdout: Buffer.from(""),
        stderr: Buffer.from(""),
      }) as ReturnType<typeof Bun.spawnSync>) as typeof Bun.spawnSync;

    await plugin.onServerStart?.(
      {} as never,
      {
        serviceRegistry: {
          registerProvider: (
            _type: string,
            provider: SessionProvider,
            _name: string,
          ) => {
            registeredProvider = provider;
          },
          unregisterProvider: () => undefined,
        },
        logger: {
          debug: () => undefined,
          info: () => undefined,
          warn: () => undefined,
          error: () => undefined,
        },
        storage: {
          async get() {
            return null;
          },
          async set() {},
          async delete() {
            return true;
          },
        },
      } as never,
    );

    const secretVal = ["bad", "zel", "secret"].join("-");
    await expect(
      registeredProvider!.create({
        id: "zelbad01",
        name: "bad",
        environment: { LD_PRELOAD: secretVal },
      }),
    ).rejects.toThrow(/not allowed/i);

    await expect(
      registeredProvider!.create({
        id: "zelbad02",
        name: "bad-nul",
        environment: { GOOD: `${secretVal}\0x` },
      }),
    ).rejects.toThrow(/invalid characters/i);
  });
});
