import type { ZKTecoPunchRecord } from "./types";
import { ZKTecoError, type ZKTecoProvider, type ZKTecoProviderOptions } from "./types";

/**
 * The Phase 7 placeholder: the interface, implemented by nothing.
 *
 * Audit §19 scopes Phase 7 as "model identification with the user; provider
 * adapter (documented protocols only)" — and no ZKTeco model has been
 * identified yet, so there is no protocol to implement. This stub exists so
 * the registration schema, API surface, and service seam are real and
 * testable now, and so every attempt to talk to a terminal fails with the
 * SAME honest reason instead of a confusing 404 or a simulated success.
 *
 * It must never be swapped for something that fakes data: when a model is
 * identified, a real provider joins the registry beside this one, and this
 * stub's only remaining job is to explain itself.
 */
export const ZKTECO_STUB_REASON =
  "no ZKTeco protocol implementation exists yet — the terminal model has not been identified, and audit §19 permits adapters only for documented protocols of an identified model";

export class ZKTecoStubProvider implements ZKTecoProvider {
  readonly id = "zkteco-stub";
  readonly label = "ZKTeco (model not identified)";

  constructor(private readonly options: ZKTecoProviderOptions) {
    void options; // kept for signature parity with real providers
  }

  async testConnection(): Promise<{ model: string; firmware?: string }> {
    throw new ZKTecoError("unsupported_operation", ZKTECO_STUB_REASON);
  }

  async pullRecords(_since: Date | null): Promise<ZKTecoPunchRecord[]> {
    throw new ZKTecoError("unsupported_operation", ZKTECO_STUB_REASON);
  }
}