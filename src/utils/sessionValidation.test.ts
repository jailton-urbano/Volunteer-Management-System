import { describe, it, expect } from 'vitest';

import { validateSessionResidentsForVolunteers } from './sessionValidation';

describe('validateSessionResidentsForVolunteers', () => {
  it('blocks saving a non-external session that has volunteers but no residents', () => {
    const result = validateSessionResidentsForVolunteers({
      hasVolunteers: true,
      hasResidents: false,
      isExternalGroup: false,
    });

    expect(result).toEqual({ ok: false, error: 'missingResident' });
  });

  it('allows saving a non-external session with both volunteers and residents', () => {
    const result = validateSessionResidentsForVolunteers({
      hasVolunteers: true,
      hasResidents: true,
      isExternalGroup: false,
    });

    expect(result).toEqual({ ok: true });
  });

  it('allows saving a non-external session with no volunteers regardless of residents', () => {
    const withoutResidents = validateSessionResidentsForVolunteers({
      hasVolunteers: false,
      hasResidents: false,
      isExternalGroup: false,
    });
    const withResidents = validateSessionResidentsForVolunteers({
      hasVolunteers: false,
      hasResidents: true,
      isExternalGroup: false,
    });

    expect(withoutResidents).toEqual({ ok: true });
    expect(withResidents).toEqual({ ok: true });
  });

  it('skips the resident requirement for external-group sessions', () => {
    const result = validateSessionResidentsForVolunteers({
      hasVolunteers: true,
      hasResidents: false,
      isExternalGroup: true,
    });

    expect(result).toEqual({ ok: true });
  });

  it('reports a missingResident error whose key matches the locale message id', () => {
    const result = validateSessionResidentsForVolunteers({
      hasVolunteers: true,
      hasResidents: false,
      isExternalGroup: false,
    });

    if (result.ok) {
      throw new Error('Expected validation to fail for volunteers-without-residents');
    }

    // The error key must stay in sync with messages.missingResident /
    // messages.missingResidentDescription in the manager calendar locale
    // files so the toast picks up the right copy.
    expect(result.error).toBe('missingResident');
  });
});
