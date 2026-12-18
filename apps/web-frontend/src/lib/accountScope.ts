// The account's hash on this device: it names the account's vault records, its
// engine's directory in OPFS (`kamori-web/<scope>`), its lock and its marks in
// `localStorage`. It hashes the API address with the username, so the same
// username on another API address is another scope. Nothing here imports the
// page's modules: the engine's files and the marks in `localStorage` use it too.

const ACCOUNT_SCOPE_DOMAIN = new TextEncoder().encode(
  "kamori.web-vault.account-scope.v1\0",
);

export const accountScope = async (
  cloudBaseUrl: string,
  username: string,
): Promise<string> => {
  const normalizedBaseUrl = new URL(cloudBaseUrl).toString().replace(/\/$/, "");
  const identity = new TextEncoder().encode(
    JSON.stringify([normalizedBaseUrl, username.trim().toLowerCase()]),
  );
  const input = new Uint8Array(ACCOUNT_SCOPE_DOMAIN.length + identity.length);
  input.set(ACCOUNT_SCOPE_DOMAIN);
  input.set(identity, ACCOUNT_SCOPE_DOMAIN.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", input));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
};
