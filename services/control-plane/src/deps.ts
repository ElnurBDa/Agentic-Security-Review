/** What every module receives — built once in app.ts (explicit dependencies, no globals). */
import type { ControlPlaneConfig } from "./config.ts";
import type { EventBus } from "./events/bus.ts";
import type { SecretStore } from "./secrets/store.ts";

export interface Deps {
  config: ControlPlaneConfig;
  secrets: SecretStore;
  bus: EventBus;
}
