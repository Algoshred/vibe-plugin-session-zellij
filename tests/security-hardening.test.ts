import { afterEach, describe, expect, it } from "bun:test";
import { buildTtydArgs, createPlugin } from "../src/index.js";

describe("BOFF-17634 & BOFF-17635: zellij logging redaction and ttyd loopback/auth", () => {
  const origCred = process.env.VIBE_TTYD_CREDENTIAL;

  afterEach(() => {
    if (origCred === undefined) delete process.env.VIBE_TTYD_CREDENTIAL;
    else process.env.VIBE_TTYD_CREDENTIAL = origCred;
  });

  it("binds ttyd explicitly to loopback 127.0.0.1 by default", () => {
    delete process.env.VIBE_TTYD_CREDENTIAL;
    const args = buildTtydArgs("/usr/bin/ttyd", 8081, [
      "/usr/bin/zellij",
      "attach",
      "vibe-1",
    ]);
    const iIdx = args.indexOf("-i");
    expect(iIdx).toBeGreaterThan(0);
    expect(args[iIdx + 1]).toBe("127.0.0.1");
    expect(args).toContain("--writable");
    expect(args).toContain("--port");
    expect(args).toContain("8081");
  });

  it("rejects wildcard bind hosts for ttyd", () => {
    for (const bad of ["", "0.0.0.0", "::", "[::]", "*"]) {
      expect(() =>
        buildTtydArgs(
          "/usr/bin/ttyd",
          8081,
          ["/usr/bin/zellij", "attach", "vibe-1"],
          {
            host: bad,
          },
        ),
      ).toThrow(/wildcard/i);
    }
  });

  it("attaches -c credential when configured and rejects malformed values", () => {
    const cred = ["vibe", ["synth", "pass", "789"].join("-")].join(":");
    const args = buildTtydArgs(
      "/usr/bin/ttyd",
      8081,
      ["/usr/bin/zellij", "attach", "vibe-1"],
      {
        credential: cred,
      },
    );
    const cIdx = args.indexOf("-c");
    expect(cIdx).toBeGreaterThan(0);
    expect(args[cIdx + 1]).toBe(cred);

    process.env.VIBE_TTYD_CREDENTIAL = cred;
    const envArgs = buildTtydArgs("/usr/bin/ttyd", 8081, [
      "/usr/bin/zellij",
      "attach",
      "vibe-1",
    ]);
    expect(envArgs).toContain("-c");
    expect(envArgs).toContain(cred);

    expect(() =>
      buildTtydArgs(
        "/usr/bin/ttyd",
        8081,
        ["/usr/bin/zellij", "attach", "vibe-1"],
        {
          credential: "bad cred:val",
        },
      ),
    ).toThrow(/whitespace/i);
  });

  it("never logs raw terminal commands or keystrokes in debug mode", async () => {
    const entries: Array<{
      level: string;
      msg: string;
      meta?: Record<string, unknown>;
    }> = [];
    const logger = {
      debug: (_s: string, msg: string, meta?: Record<string, unknown>) =>
        entries.push({ level: "debug", msg, meta }),
      info: (_s: string, msg: string, meta?: Record<string, unknown>) =>
        entries.push({ level: "info", msg, meta }),
      warn: (_s: string, msg: string, meta?: Record<string, unknown>) =>
        entries.push({ level: "warn", msg, meta }),
      error: (_s: string, msg: string, meta?: Record<string, unknown>) =>
        entries.push({ level: "error", msg, meta }),
    };

    const sessions = [
      {
        id: "sess-z1",
        name: "test",
        status: "active",
        provider: "zellij",
        createdAt: new Date().toISOString(),
        metadata: { zellijSessionName: "vibe-nonexistent-zellij" },
      },
    ];
    let registeredProvider:
      | {
          sendCommand: (id: string, cmd: string) => Promise<void>;
          sendKeys: (id: string, keys: string) => Promise<void>;
        }
      | undefined;

    const plugin = createPlugin({ profileId: "test", dataDir: "/tmp" });
    await plugin
      .onServerStart?.(undefined, {
        logger,
        storage: {
          get: async (_ns: string, key: string) =>
            (key === "sessions" ? sessions : null) as never,
          set: async () => undefined,
          delete: async () => true,
        },
        serviceRegistry: {
          registerProvider: (_type: string, p: unknown) => {
            registeredProvider = p as typeof registeredProvider;
          },
        },
      })
      ?.catch(() => undefined);

    expect(registeredProvider).toBeDefined();
    const secretCmd = [
      "export",
      "ZELLIJ_SECRET=" + ["synth", "zj", "555"].join("_"),
    ].join(" ");
    const secretKeys = ["zellij", "secret", "keys", "99"].join("-");

    await registeredProvider
      ?.sendCommand("sess-z1", secretCmd)
      .catch(() => undefined);
    await registeredProvider
      ?.sendKeys("sess-z1", secretKeys)
      .catch(() => undefined);

    const serialized = JSON.stringify(entries);
    expect(serialized).not.toContain(secretCmd);
    expect(serialized).not.toContain(secretKeys);

    const debugCmd = entries.find(
      (e) => e.level === "debug" && e.msg === "Sending command",
    );
    expect(debugCmd?.meta).toEqual({
      sessionId: "sess-z1",
      length: secretCmd.length,
    });

    const debugKeys = entries.find(
      (e) => e.level === "debug" && e.msg === "Sending keys",
    );
    expect(debugKeys?.meta).toEqual({
      sessionId: "sess-z1",
      length: secretKeys.length,
    });
  });
});
