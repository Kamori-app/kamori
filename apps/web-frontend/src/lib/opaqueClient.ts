import initOpaqueWasm, {
  decrypt_vault_bytes,
  derive_account_recovery_keypair,
  encrypt_account_master_key_for_device,
  encrypt_vault_bytes,
  generate_web_device_identity,
  generate_qr_svg,
  encrypt_group_key_for_peer,
  decrypt_group_key_from_peer,
  opaque_signin_finish,
  opaque_signin_start,
  opaque_signup_finish,
  opaque_signup_start,
  master_key_to_recovery_phrase,
  recovery_phrase_to_master_key,
  unwrap_account_master_key,
  wrap_account_master_key,
} from "#lib/wasm/crypto-core-lib/crypto_core_lib.js";
import { normalizeByteArray } from "#lib/binary.ts";

/**
 * Browser-side OPAQUE helpers backed by generated wasm-bindgen exports.
 */
const textEncoder = new TextEncoder();

let initPromise: Promise<void> | null = null;

interface OpaqueStartPayload {
  flow_id: string;
  opaque_start_request: Uint8Array;
}

interface OpaqueFinishPayload {
  opaque_finish_request: Uint8Array;
  export_key: Uint8Array;
}

export interface WebDeviceIdentity {
  signing_private_key: Uint8Array;
  signing_public_key: Uint8Array;
  hpke_private_key: Uint8Array;
  hpke_public_key: Uint8Array;
}

export interface OperationEnvelopeV1 {
  space_id: string;
  stream_id: string;
  client_op_id: string;
  author_device_id: string;
  key_epoch: number;
  envelope_kind: "operation" | "snapshot" | "control";
  cipher_suite: "xchacha20_poly1305" | "aes256_gcm";
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  signature: Uint8Array;
}

/**
 * Initializes OPAQUE wasm runtime exactly once per page lifetime.
 */
const ensureOpaqueRuntime = async (): Promise<void> => {
  if (!initPromise) {
    initPromise = initOpaqueWasm().then(() => undefined);
  }
  await initPromise;
};

/**
 * Starts OPAQUE signup client flow.
 */
export const opaqueSignupStart = async (
  password: string,
): Promise<OpaqueStartPayload> => {
  await ensureOpaqueRuntime();
  return opaque_signup_start(
    textEncoder.encode(password),
  ) as OpaqueStartPayload;
};

/**
 * Finishes OPAQUE signup client flow.
 */
export const opaqueSignupFinish = async (
  flowId: string,
  password: string,
  opaqueServerMessage: Uint8Array,
): Promise<OpaqueFinishPayload> => {
  await ensureOpaqueRuntime();
  return opaque_signup_finish(
    flowId,
    textEncoder.encode(password),
    opaqueServerMessage,
  ) as OpaqueFinishPayload;
};

/**
 * Starts OPAQUE signin client flow.
 */
export const opaqueSigninStart = async (
  password: string,
): Promise<OpaqueStartPayload> => {
  await ensureOpaqueRuntime();
  return opaque_signin_start(
    textEncoder.encode(password),
  ) as OpaqueStartPayload;
};

/**
 * Finishes OPAQUE signin client flow.
 */
export const opaqueSigninFinish = async (
  flowId: string,
  password: string,
  opaqueServerMessage: Uint8Array,
): Promise<OpaqueFinishPayload> => {
  await ensureOpaqueRuntime();
  return opaque_signin_finish(
    flowId,
    textEncoder.encode(password),
    opaqueServerMessage,
  ) as OpaqueFinishPayload;
};

/**
 * Generates QR SVG markup locally in browser wasm runtime.
 */
export const generateQrSvg = async (payload: string): Promise<string> => {
  await ensureOpaqueRuntime();
  return generate_qr_svg(payload) as string;
};

export const generateWebDeviceIdentity = async (): Promise<WebDeviceIdentity> => {
  await ensureOpaqueRuntime();
  return generate_web_device_identity() as WebDeviceIdentity;
};

export const deriveAccountRecoveryKeypair = async (
  masterKey: Uint8Array,
): Promise<{ private_key: Uint8Array; public_key: Uint8Array }> => {
  await ensureOpaqueRuntime();
  const identity = derive_account_recovery_keypair(masterKey) as {
    private_key?: unknown;
    public_key?: unknown;
  };
  return {
    private_key: normalizeByteArray(
      identity.private_key,
      32,
      "Account recovery private key",
    ),
    public_key: normalizeByteArray(
      identity.public_key,
      32,
      "Account recovery public key",
    ),
  };
};

export const encryptVaultBytes = async (
  masterKey: Uint8Array,
  plaintext: Uint8Array,
): Promise<Uint8Array> => {
  await ensureOpaqueRuntime();
  return encrypt_vault_bytes(masterKey, plaintext);
};

export const decryptVaultBytes = async (
  masterKey: Uint8Array,
  encrypted: Uint8Array,
): Promise<Uint8Array> => {
  await ensureOpaqueRuntime();
  return decrypt_vault_bytes(masterKey, encrypted);
};

export const wrapAccountMasterKey = async (
  exportKey: Uint8Array,
  masterKey: Uint8Array,
): Promise<Uint8Array> => {
  await ensureOpaqueRuntime();
  return wrap_account_master_key(exportKey, masterKey);
};

export const unwrapAccountMasterKey = async (
  exportKey: Uint8Array,
  encryptedMasterKey: Uint8Array,
): Promise<Uint8Array> => {
  await ensureOpaqueRuntime();
  return unwrap_account_master_key(exportKey, encryptedMasterKey);
};

export const encryptAccountMasterKeyForDevice = async (
  masterKey: Uint8Array,
  hpkePublicKey: Uint8Array,
  flowId: string,
): Promise<Uint8Array> => {
  await ensureOpaqueRuntime();
  return encrypt_account_master_key_for_device(
    masterKey,
    hpkePublicKey,
    flowId,
  );
};

export const masterKeyToRecoveryPhrase = async (
  masterKey: Uint8Array,
): Promise<string> => {
  await ensureOpaqueRuntime();
  return master_key_to_recovery_phrase(masterKey);
};

export const recoveryPhraseToMasterKey = async (
  phrase: string,
): Promise<Uint8Array> => {
  await ensureOpaqueRuntime();
  return recovery_phrase_to_master_key(phrase);
};

export const wrapSpaceKeyForDevice = async (
  spaceKey: Uint8Array,
  hpkePublicKey: Uint8Array,
): Promise<unknown> => {
  await ensureOpaqueRuntime();
  return encrypt_group_key_for_peer(spaceKey, hpkePublicKey);
};

export const unwrapSpaceKeyForDevice = async (
  encryptedPackage: unknown,
  hpkePrivateKey: Uint8Array,
): Promise<Uint8Array> => {
  await ensureOpaqueRuntime();
  return decrypt_group_key_from_peer(encryptedPackage, hpkePrivateKey);
};

export const wrapSpaceKeyForAccountRecovery = async (
  masterKey: Uint8Array,
  spaceKey: Uint8Array,
): Promise<unknown> => {
  const identity = await deriveAccountRecoveryKeypair(masterKey);
  try {
    return await wrapSpaceKeyForDevice(spaceKey, identity.public_key);
  } finally {
    identity.private_key.fill(0);
  }
};

export const unwrapSpaceKeyFromAccountRecovery = async (
  masterKey: Uint8Array,
  encryptedPackage: unknown,
): Promise<Uint8Array> => {
  const identity = await deriveAccountRecoveryKeypair(masterKey);
  try {
    return await unwrapSpaceKeyForDevice(encryptedPackage, identity.private_key);
  } finally {
    identity.private_key.fill(0);
  }
};
