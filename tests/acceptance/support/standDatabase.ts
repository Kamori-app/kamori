// The acceptance stack's PostgreSQL, for the changes only an operator makes.
// The stack publishes no database port, so the specs run `psql` in its container,
// with the container engine `scripts/acceptance.sh` chose for the stack.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const acceptance = fileURLToPath(new URL("..", import.meta.url));

/** Runs `sql` in the stack's database, with `variables` as psql variables, and answers its output. */
function psql(sql: string, variables: Record<string, string>): string {
  const engine = process.env.KAMORI_ACCEPTANCE_CONTAINER_ENGINE;
  if (!engine) {
    throw new Error("KAMORI_ACCEPTANCE_CONTAINER_ENGINE is not set: run the suite with scripts/acceptance.sh, which exports the engine it chose");
  }
  return execFileSync(engine, [
    "compose", "--project-directory", acceptance, "-f", `${acceptance}compose.yaml`,
    "exec", "-T", "postgres",
    "psql", "-U", "kamori", "-d", "kamori_acceptance", "-v", "ON_ERROR_STOP=1", "-q", "-A", "-t",
    ...Object.entries(variables).flatMap(([name, value]) => ["-v", `${name}=${value}`]),
    "-f", "-",
  ], { input: sql, encoding: "utf8" });
}

/**
 * Suspends the account `username` as the operator console does
 * (`admin/repositories.rs`, `suspend_account`): it sets `suspended_at` and
 * `suspension_reason`, and revokes the account's refresh tokens, in one
 * transaction. The audit row is left out: it needs an operator.
 */
export function suspendAccount(username: string): void {
  const changed = psql(`
    BEGIN;
    WITH suspended AS (
      UPDATE users SET suspended_at = now(), suspension_reason = 'acceptance: suspended by the spec'
      WHERE username = :'username' AND deleted_at IS NULL
      RETURNING id
    ), revoked AS (
      UPDATE refresh_tokens
      SET revoked_at = COALESCE(revoked_at, now()), user_agent = NULL, ip_address = NULL
      WHERE user_id IN (SELECT id FROM suspended)
    )
    SELECT count(*) FROM suspended;
    COMMIT;
  `, { username: username.trim().toLowerCase() });
  if (changed.trim() !== "1") throw new Error(`Suspending ${username} changed ${changed.trim() || "no"} accounts, not one`);
}
