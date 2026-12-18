// Checks of the token answers' contract at compile time: `check` fails when one
// breaks. Nothing imports this file, and nothing here runs.
import { accessTokenAnswers, type PageSession } from "./tokens";

/** The engine's account is required: without it, another account's refreshed token would reach the engine. */
export function answersWithoutTheAccountDoNotCompile(session: PageSession) {
  // @ts-expect-error accessTokenAnswers needs the engine's account.
  return accessTokenAnswers(session);
}
