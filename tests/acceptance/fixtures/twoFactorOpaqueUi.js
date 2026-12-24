// The password proof needs a server; these tests are about the code that follows it.
export * from "../../../apps/web-frontend/src/lib/opaqueClient.ts";
export const opaqueSigninStart = async (password) => ({ flow_id: password, opaque_start_request: new Uint8Array([1]) });
export const opaqueSigninFinish = async (_flow, password) => ({
  opaque_finish_request: new TextEncoder().encode(password), export_key: new Uint8Array(32),
});
