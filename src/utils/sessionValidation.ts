/**
 * Pure validation helpers for manager calendar sessions.
 *
 * Keeping these as pure functions (separated from the React component that
 * consumes them) makes the business rules easy to unit test without spinning
 * up the full UI.
 */

/**
 * Input describing the relevant shape of a session for resident validation.
 *
 * - `hasVolunteers`: whether the session currently has at least one assigned
 *   individual volunteer.
 * - `hasResidents`: whether the session currently has at least one assigned
 *   resident.
 * - `isExternalGroup`: whether this session is served by an external group
 *   (in which case individual residents are not required).
 */
export interface SessionResidentValidationInput {
  hasVolunteers: boolean;
  hasResidents: boolean;
  isExternalGroup: boolean;
}

export type SessionValidationError = 'missingResident';

export type SessionValidationResult =
  | { ok: true }
  | { ok: false; error: SessionValidationError };

/**
 * Ensures that a session that has at least one assigned volunteer also has
 * at least one assigned resident. External-group sessions are exempt from
 * this rule because the "participants" are the external group itself.
 *
 * Returns `{ ok: true }` when the session satisfies the rule, otherwise
 * returns `{ ok: false, error: 'missingResident' }`. The error key maps to
 * the `messages.missingResident` / `messages.missingResidentDescription`
 * entries in the manager calendar locale files.
 */
export const validateSessionResidentsForVolunteers = (
  input: SessionResidentValidationInput
): SessionValidationResult => {
  const { hasVolunteers, hasResidents, isExternalGroup } = input;

  if (isExternalGroup) {
    return { ok: true };
  }

  if (hasVolunteers && !hasResidents) {
    return { ok: false, error: 'missingResident' };
  }

  return { ok: true };
};
