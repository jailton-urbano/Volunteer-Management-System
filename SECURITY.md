# Security Review

This document captures the results of a security review of the Volunteer
Management System. It lists the vulnerabilities that were found, notes the
ones that were fixed in this PR, and calls out the issues that still need to
be addressed by the project maintainers.

## Summary

| # | Severity | Area                                | Fixed in this PR |
|---|----------|-------------------------------------|------------------|
| 1 | Critical | Plaintext password fallback         | Yes              |
| 2 | Critical | `'placeholder-hash'` user default   | Yes              |
| 3 | High     | Unsalted SHA-256 password hashing   | Yes              |
| 4 | High     | `passwordHash` leaked to console    | Yes              |
| 5 | Medium   | Noisy auth debug logs               | Yes              |
| 6 | Medium   | Duplicated crypto code in Profile   | Yes              |
| 7 | High     | Auth relies only on `localStorage`  | No (see below)   |
| 8 | High     | No Firestore Security Rules in repo | No (see below)   |
| 9 | High     | Shared default password "Welcome123!" | No (see below) |
| 10| Medium   | `npm audit` transitive vulns        | No (see below)   |

A broader scan for common web-app security issues was also performed. The
following categories were checked and **no issues were found**:

* **Hardcoded API keys / secrets.** The Firebase config reads from
  `VITE_FIREBASE_*` environment variables (see
  [`src/lib/firebase.ts`](src/lib/firebase.ts)). The Firebase Web API key is
  not a secret — it is a public client identifier and must be paired with
  Firestore Security Rules for access control.
* **SQL injection.** The app does not use SQL; data access goes through the
  Firestore SDK, whose query API is parameterised.
* **NoSQL injection / unsafe query construction.** All Firestore queries use
  typed `where(...)` clauses — no string interpolation into queries.
* **`eval` / `dangerouslySetInnerHTML` / unsafe HTML injection.** None found
  in the codebase.
* **Overly permissive CORS or exposed debug endpoints.** The app is a
  single-page React app with no server-side CORS configuration to
  misconfigure. No debug routes or admin backdoors are exposed.

## Fixed in this PR

### 1. Plaintext password fallback *(critical)*

`src/pages/Login.jsx`, `src/pages/manager/Settings.tsx`, and
`src/pages/volunteer/Profile.jsx` each had a fallback branch that compared
the user-supplied password directly against `userData.passwordHash` as a
plaintext string when the stored value did not "look like" a hash
(`length === 64 && /^[a-f0-9]+$/i` on login, `length < 30` elsewhere).

Because Firestore documents are writable by anyone who can authenticate to
the app, any attacker able to create or mutate a `users` document could set
`passwordHash: "hunter2"` and then log in by typing `hunter2` in the login
form. The fallback also meant that the "placeholder-hash" default below
(issue 2) accepted `placeholder-hash` as a valid password.

All three call sites now route through a single `verifyPassword(password,
storedHash)` helper in `src/utils/crypto.ts` that only accepts bcrypt hashes
or legacy unsalted SHA-256 digests, and rejects everything else.

### 2. `'placeholder-hash'` used as a default password hash *(critical)*

`src/hooks/useFirestoreUsers.ts#useAddUser` defaulted `passwordHash` to the
literal string `'placeholder-hash'` when the caller did not supply one.
Combined with the plaintext fallback above, this meant any account created
through this path (or any stray script that forgot to pass a password hash)
could be logged into by typing `placeholder-hash`.

The hook now **throws** if `passwordHash` is missing, forcing all call
sites to compute a real bcrypt hash via `hashPassword` before calling
`addUser`.

### 3. Unsalted SHA-256 password hashing *(high)*

Password hashes were produced with unsalted SHA-256. Unsalted SHA-256 is a
very fast hash, which makes it trivially breakable by rainbow tables and
GPU-accelerated brute force. `bcryptjs` was already present as a
dependency but unused.

`src/utils/crypto.ts` now exposes:

* `hashPassword(password)` — bcrypt hash with a per-password salt and a
  tunable work factor (default 10 rounds).
* `verifyPassword(password, storedHash)` — accepts bcrypt hashes (new
  accounts) **and** legacy 64-char SHA-256 digests (existing accounts), so
  old users keep working. Plaintext / unknown formats are rejected.
* `isLegacySha256Hash(storedHash)` — used by the login flow to
  opportunistically re-hash legacy digests with bcrypt on successful
  authentication, phasing out the weaker hash over time.

All producers of password hashes (`Login.jsx`, `Settings.tsx`, `Profile.jsx`,
`Volunteers.tsx`) now call `hashPassword` / `verifyPassword`. The
`createHash` export is kept as a deprecated alias to avoid breaking any
stray callers; it should not be used for new code.

### 4. `passwordHash` leaked to the browser console *(high)*

`src/hooks/useFirestoreUsers.ts` dumped the full result of the users
snapshot — including every user's `passwordHash` — with
`console.log('Loaded users:', data)` on every snapshot. Any manager or
volunteer who opened DevTools would see every stored credential hash.

The log statement has been removed with a prominent comment warning
against re-adding it.

### 5. Noisy authentication debug logs *(medium)*

`src/components/auth/ProtectedRoute.tsx` emitted five `console.log`
statements that exposed the current user's role and authentication state
to the browser console on every navigation. These have been removed.

### 6. Duplicated (and subtly divergent) crypto code *(medium)*

`src/pages/volunteer/Profile.jsx` defined its own ~85-line SHA-256 and
`createHash` implementations that duplicated `src/utils/crypto.ts`.
Keeping two implementations of a security-critical primitive in sync is a
footgun. The duplicated code has been removed — `Profile.jsx` now uses
`hashPassword` and `verifyPassword` from the shared utility, the same as
every other caller.

## Known issues **not** fixed in this PR

These require larger architectural changes or operational decisions that
are out of scope for an incremental security-hardening PR. They should be
tracked and addressed in follow-ups.

### 7. Authentication state lives only in `localStorage` *(high)*

`ProtectedRoute` only checks `localStorage` for `role`, `userId`, and
`user`. Because those values are entirely attacker-controllable on the
client, a user can elevate themselves to `manager` by running

```js
localStorage.setItem('role', 'manager');
localStorage.setItem('userId', 'anything');
localStorage.setItem('user', '{}');
```

in DevTools and refreshing. The only reason this is not catastrophic today
is that the app talks to Firestore directly; the real access-control
boundary needs to live in Firestore Security Rules (see issue 8).

**Recommended fix:** migrate to Firebase Authentication so that the client
holds a signed ID token (not just arbitrary `localStorage` data), and
enforce role checks server-side via Firestore rules. Alternatively, if the
custom user model is kept, move sensitive operations behind Cloud Functions
that verify the caller's identity from a signed token.

### 8. No Firestore Security Rules in the repository *(high)*

There is no `firestore.rules` file in the repository, and `firebase.json`
is not checked in either. In Firestore's default "test mode", rules allow
any client that knows the project ID to read and write every document —
which would make the `users` collection (containing password hashes)
world-readable and world-writable.

**Recommended fix:** add a `firestore.rules` file that:

* Denies access by default.
* Allows a user to read/update only their own `users` document.
* Restricts writes to the `users` and `volunteers` collections to callers
  whose `request.auth.token.role == 'manager'` (requires moving to
  Firebase Auth + custom claims, see issue 7).
* Never allows a client to read the `passwordHash` field at all.

Until these rules are in place the Firestore project is effectively
publicly writable, which renders client-side hardening (including this PR)
mostly cosmetic from an attacker's point of view.

### 9. Shared default password `Welcome123!` for new volunteers *(high)*

`src/pages/manager/Volunteers.tsx` creates every new volunteer — both
through the "Add volunteer" dialog and through CSV import — with the
hardcoded default password `Welcome123!`. The literal string is in the
public GitHub repo, so anyone can try it against every known username.

This PR makes the hash bcrypt-salted (so one cracked hash does not break
the others), but does not change the default password itself. A follow-up
should:

* Generate a cryptographically-random per-volunteer default password.
* Display/distribute it to the manager creating the account (e.g. a toast
  on single-creation, an exported CSV on bulk import).
* Force a password change on first login (requires a `mustChangePassword`
  flag on the user document).

### 10. Transitive `npm audit` findings *(mixed)*

`npm audit` reports 22 vulnerabilities at the time of writing (1 low, 8
moderate, 10 high, 3 critical). They are all transitive, coming from
`jspdf`, `react-router-dom`, `axios`, and the Vite toolchain. Most can be
addressed with `npm audit fix`, but the critical `jspdf` and `protobufjs`
findings require a major-version bump that may have breaking changes.
Schedule a dependency-upgrade pass separately from this security-hardening
PR.

## Threat model notes

* **Firebase Web API key.** This key is not a credential. It identifies
  the Firebase project to the client and is intended to be public. Do not
  treat it as a secret.
* **`VITE_*` environment variables.** Vite inlines any variable prefixed
  with `VITE_` into the client bundle. Never put a genuine secret behind a
  `VITE_*` name.
* **Logging.** As a rule of thumb, do not log any object whose shape
  includes `passwordHash`, `token`, `authToken`, `session`, or any field
  that was originally a secret. If you need to debug a user record,
  destructure off the sensitive fields first.
