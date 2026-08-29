// Credentials for the attach-mode primary (DesktopAppSettings.wslAttach).
//
// A desktop-spawned backend receives a bootstrap seed on stdin that the
// renderer exchanges for bearer sessions at will. An attached backend — the
// standing WSL background service — is not launched by the desktop, so no
// seed exists. Instead the desktop pairs the way any other client of that
// service does: mint a one-time pairing credential (through the service's
// own CLI inside the distro, which writes to the database the server reads),
// exchange it once for a 30-day bearer session, and keep that session
// encrypted at rest (Electron safeStorage) under the desktop state dir.
//
// Warm launches therefore cost one HTTP session check; the CLI is only
// invoked when there is no usable session for the service's origin.

import {
  bootstrapRemoteBearerSession,
  fetchRemoteSessionState,
} from "@t3tools/client-runtime/authorization";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Encoding from "effect/Encoding";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Semaphore from "effect/Semaphore";
import * as HttpClient from "effect/unstable/http/HttpClient";

import * as DesktopEnvironment from "../app/DesktopEnvironment.ts";
import * as DesktopObservability from "../app/DesktopObservability.ts";
import * as ElectronSafeStorage from "../electron/ElectronSafeStorage.ts";
import * as DesktopWslEnvironment from "./DesktopWslEnvironment.ts";

const { logInfo: logAttachAuthInfo, logWarning: logAttachAuthWarning } =
  DesktopObservability.makeComponentLogger("desktop-wsl-attach-auth");

const SESSION_FILE_NAME = "wsl-attach-session.json";
// Don't reuse a session that is about to expire; mint a fresh one instead.
const SESSION_EXPIRY_MARGIN_MS = 24 * 60 * 60 * 1000;

const PersistedAttachSession = Schema.Struct({
  version: Schema.Literal(1),
  origin: Schema.String,
  // base64(safeStorage.encryptString(bearerToken))
  encryptedBearerToken: Schema.String,
  expiresAtEpochMs: Schema.Number,
});
type PersistedAttachSession = typeof PersistedAttachSession.Type;
const decodePersistedAttachSession = Schema.decodeUnknownEffect(
  Schema.fromJsonString(PersistedAttachSession),
);
const encodePersistedAttachSession = Schema.encodeEffect(
  Schema.fromJsonString(PersistedAttachSession),
);

export class DesktopWslAttachAuthPairingError extends Schema.TaggedErrorClass<DesktopWslAttachAuthPairingError>()(
  "DesktopWslAttachAuthPairingError",
  { origin: Schema.String, distro: Schema.NullOr(Schema.String) },
) {
  override get message(): string {
    return `Could not mint a pairing credential for the WSL service at ${this.origin} (distro ${this.distro ?? "default"}). Is the T3 Code background service installed and running in the distro?`;
  }
}

export class DesktopWslAttachAuthExchangeError extends Schema.TaggedErrorClass<DesktopWslAttachAuthExchangeError>()(
  "DesktopWslAttachAuthExchangeError",
  { origin: Schema.String, cause: Schema.Defect() },
) {
  override get message(): string {
    return `Could not exchange the pairing credential for a session with the WSL service at ${this.origin}.`;
  }
}

export const DesktopWslAttachAuthError = Schema.Union([
  DesktopWslAttachAuthPairingError,
  DesktopWslAttachAuthExchangeError,
]);
export type DesktopWslAttachAuthError = typeof DesktopWslAttachAuthError.Type;

export class DesktopWslAttachAuth extends Context.Service<
  DesktopWslAttachAuth,
  {
    readonly getBearerToken: (input: {
      readonly httpBaseUrl: URL;
      readonly distro: string | null;
    }) => Effect.Effect<string, DesktopWslAttachAuthError>;
  }
>()("@t3tools/desktop/wsl/DesktopWslAttachAuth") {}

export const make = Effect.gen(function* () {
  const environment = yield* DesktopEnvironment.DesktopEnvironment;
  const fileSystem = yield* FileSystem.FileSystem;
  const safeStorage = yield* ElectronSafeStorage.ElectronSafeStorage;
  const wslEnvironment = yield* DesktopWslEnvironment.DesktopWslEnvironment;
  const httpClient = yield* HttpClient.HttpClient;
  const mutex = yield* Semaphore.make(1);
  const sessionPath = environment.path.join(environment.stateDir, SESSION_FILE_NAME);

  const readPersistedSession = fileSystem
    .readFileString(sessionPath)
    .pipe(Effect.flatMap(decodePersistedAttachSession), Effect.option);

  const decryptPersistedSession = (session: PersistedAttachSession) =>
    Effect.gen(function* () {
      const available = yield* safeStorage.isEncryptionAvailable;
      if (!available) return Option.none<string>();
      const bytes = yield* Effect.fromResult(Encoding.decodeBase64(session.encryptedBearerToken));
      return Option.some(yield* safeStorage.decryptString(bytes));
    }).pipe(Effect.orElseSucceed(() => Option.none<string>()));

  const persistSession = (origin: URL, bearerToken: string, expiresAtEpochMs: number) =>
    Effect.gen(function* () {
      const available = yield* safeStorage.isEncryptionAvailable;
      if (!available) {
        yield* logAttachAuthWarning(
          "safeStorage encryption unavailable; WSL attach session will be re-paired next launch",
        );
        return;
      }
      const encrypted = Encoding.encodeBase64(yield* safeStorage.encryptString(bearerToken));
      const encoded = yield* encodePersistedAttachSession({
        version: 1,
        origin: origin.href,
        encryptedBearerToken: encrypted,
        expiresAtEpochMs,
      });
      yield* fileSystem.makeDirectory(environment.stateDir, { recursive: true });
      yield* fileSystem.writeFileString(sessionPath, `${encoded}\n`);
    }).pipe(
      Effect.catch((error) =>
        logAttachAuthWarning("failed to persist WSL attach session", { error: String(error) }),
      ),
    );

  // A stored session is only trusted after the service confirms it: the
  // service may have been reinstalled (fresh database) since it was minted.
  const validateSession = (origin: URL, bearerToken: string) =>
    fetchRemoteSessionState({ httpBaseUrl: origin.href, bearerToken }).pipe(
      Effect.provideService(HttpClient.HttpClient, httpClient),
      Effect.as(true),
      Effect.orElseSucceed(() => false),
    );

  const reusePersistedSession = (origin: URL) =>
    Effect.gen(function* () {
      const persisted = yield* readPersistedSession;
      if (Option.isNone(persisted)) return Option.none<string>();
      const session = persisted.value;
      if (session.origin !== origin.href) return Option.none<string>();
      const now = yield* Clock.currentTimeMillis;
      if (session.expiresAtEpochMs - now < SESSION_EXPIRY_MARGIN_MS) {
        return Option.none<string>();
      }
      const bearerToken = yield* decryptPersistedSession(session);
      if (Option.isNone(bearerToken)) return Option.none<string>();
      const valid = yield* validateSession(origin, bearerToken.value);
      return valid ? bearerToken : Option.none<string>();
    });

  const pairFresh = Effect.fn("desktop.wslAttachAuth.pairFresh")(function* (input: {
    readonly httpBaseUrl: URL;
    readonly distro: string | null;
  }) {
    const origin = input.httpBaseUrl;
    const credential = yield* wslEnvironment.issueServicePairingCredential(input.distro);
    if (Option.isNone(credential)) {
      return yield* new DesktopWslAttachAuthPairingError({
        origin: origin.href,
        distro: input.distro,
      });
    }
    const issuedAtMs = yield* Clock.currentTimeMillis;
    const session = yield* bootstrapRemoteBearerSession({
      httpBaseUrl: origin.href,
      credential: credential.value.credential,
      clientMetadata: {
        label: "T3 Code Desktop",
        deviceType: "desktop",
      },
    }).pipe(
      Effect.provideService(HttpClient.HttpClient, httpClient),
      Effect.mapError(
        (cause) => new DesktopWslAttachAuthExchangeError({ origin: origin.href, cause }),
      ),
    );
    const expiresAtEpochMs = issuedAtMs + session.expires_in * 1000;
    yield* persistSession(origin, session.access_token, expiresAtEpochMs);
    yield* logAttachAuthInfo("paired with WSL service", {
      origin: origin.href,
      distro: input.distro ?? "default",
      expiresAtEpochMs,
    });
    return session.access_token;
  });

  const getBearerToken: DesktopWslAttachAuth["Service"]["getBearerToken"] = (input) =>
    mutex
      .withPermits(1)(
        Effect.gen(function* () {
          const reused = yield* reusePersistedSession(input.httpBaseUrl);
          if (Option.isSome(reused)) {
            return reused.value;
          }
          return yield* pairFresh(input);
        }),
      )
      .pipe(Effect.withSpan("desktop.wslAttachAuth.getBearerToken"));

  return DesktopWslAttachAuth.of({ getBearerToken });
});

export const layer = Layer.effect(DesktopWslAttachAuth, make);
