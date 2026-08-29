import * as NodeServices from "@effect/platform-node/NodeServices";
import { assert, describe, it } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as HttpClient from "effect/unstable/http/HttpClient";
import * as HttpClientResponse from "effect/unstable/http/HttpClientResponse";

import * as DesktopConfig from "../app/DesktopConfig.ts";
import * as DesktopEnvironment from "../app/DesktopEnvironment.ts";
import * as ElectronSafeStorage from "../electron/ElectronSafeStorage.ts";
import * as DesktopWslAttachAuth from "./DesktopWslAttachAuth.ts";
import * as DesktopWslEnvironment from "./DesktopWslEnvironment.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const safeStorageLayer = Layer.succeed(ElectronSafeStorage.ElectronSafeStorage, {
  isEncryptionAvailable: Effect.succeed(true),
  encryptString: (value) => Effect.succeed(textEncoder.encode(`encrypted:${value}`)),
  decryptString: (value) => Effect.succeed(textDecoder.decode(value).slice("encrypted:".length)),
  selectedStorageBackend: Effect.succeed(Option.none()),
});

const jsonResponse = (request: Parameters<typeof HttpClientResponse.fromWeb>[0], body: unknown) =>
  HttpClientResponse.fromWeb(
    request,
    new Response(JSON.stringify(body), {
      status: 200,
      headers: { "content-type": "application/json" },
    }),
  );

const ORIGIN = new URL("http://127.0.0.1:3773");

describe("DesktopWslAttachAuth", () => {
  it.effect("pairs through the service CLI once and reuses the persisted session", () =>
    Effect.gen(function* () {
      const fileSystem = yield* FileSystem.FileSystem;
      const baseDir = yield* fileSystem.makeTempDirectoryScoped({
        prefix: "t3-desktop-wsl-attach-auth-test-",
      });
      let mintCount = 0;
      let exchangeCount = 0;
      let sessionCheckCount = 0;

      const environmentLayer = DesktopEnvironment.layer({
        dirname: "/repo/apps/desktop/src",
        homeDirectory: baseDir,
        platform: "win32",
        processArch: "arm64",
        appVersion: "1.2.3",
        appPath: "/repo",
        isPackaged: true,
        resourcesPath: "/missing/resources",
        runningUnderArm64Translation: false,
      }).pipe(
        Layer.provide(
          Layer.mergeAll(NodeServices.layer, DesktopConfig.layerTest({ T3CODE_HOME: baseDir })),
        ),
      );
      const httpClientLayer = Layer.succeed(
        HttpClient.HttpClient,
        HttpClient.make((request) => {
          const url = new URL(request.url);
          if (url.pathname === "/oauth/token") {
            exchangeCount += 1;
            return Effect.succeed(
              jsonResponse(request, {
                access_token: `bearer-${String(exchangeCount)}`,
                issued_token_type: "urn:ietf:params:oauth:token-type:access_token",
                token_type: "Bearer",
                expires_in: 30 * 24 * 60 * 60,
                scope: "orchestration:read",
              }),
            );
          }
          if (url.pathname === "/api/auth/session") {
            sessionCheckCount += 1;
            return Effect.succeed(
              jsonResponse(request, {
                authenticated: true,
                auth: {
                  policy: "remote-reachable",
                  bootstrapMethods: ["one-time-token"],
                  sessionMethods: ["bearer-access-token"],
                  sessionCookieName: "t3_session",
                },
              }),
            );
          }
          return Effect.die(`unexpected request ${request.url}`);
        }),
      );
      const wslLayer = DesktopWslEnvironment.layerTest({
        isAvailable: true,
        issueServicePairingCredential: () => {
          mintCount += 1;
          return Option.some({ credential: "PAIRTOKEN", expiresAt: "" });
        },
      });
      // A fresh layer per call mirrors separate desktop launches: only the
      // encrypted session file on disk carries over.
      const dependencies = Layer.mergeAll(
        environmentLayer,
        safeStorageLayer,
        httpClientLayer,
        wslLayer,
        NodeServices.layer,
      );
      const getToken = Effect.gen(function* () {
        const auth = yield* DesktopWslAttachAuth.DesktopWslAttachAuth;
        return yield* auth.getBearerToken({ httpBaseUrl: ORIGIN, distro: "Ubuntu" });
      }).pipe(Effect.provide(DesktopWslAttachAuth.layer.pipe(Layer.provide(dependencies))));

      const first = yield* getToken;
      assert.equal(first, "bearer-1");
      assert.equal(mintCount, 1);
      assert.equal(exchangeCount, 1);
      assert.equal(sessionCheckCount, 0);

      const stateDir = yield* DesktopEnvironment.DesktopEnvironment.pipe(
        Effect.map((environment) => environment.stateDir),
        Effect.provide(environmentLayer),
      );
      const sessionFile = yield* fileSystem.readFileString(`${stateDir}/wsl-attach-session.json`);
      assert.include(sessionFile, ORIGIN.href);
      assert.notInclude(sessionFile, "bearer-1");

      const second = yield* getToken;
      assert.equal(second, "bearer-1");
      assert.equal(mintCount, 1);
      assert.equal(exchangeCount, 1);
      assert.equal(sessionCheckCount, 1);
    }).pipe(Effect.scoped, Effect.provide(NodeServices.layer)),
  );
});
