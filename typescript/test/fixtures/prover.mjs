// The SDK WASM constructor fetches circuit data before even a local key lookup.
// Keep the stdio fixtures offline and bind test identities to their keys.
import { createHash } from "node:crypto";
import { PsyProvider } from "../../dist/sdk.js";
PsyProvider.prototype.initialize = async function () {
  this.server = {
    get_builtin_public_key_hash: (key, type, fp) =>
      createHash("sha256").update(JSON.stringify([key, type, fp])).digest("hex"),
    register_user() { throw Error("Unexpected registration"); },
    free() {},
  };
};
