# ADR-0005 — TOTP multi-factor authentication for panel users

- **Status:** Proposed
- **Date:** 2026-12-26
- **Issue:** #135

## Context

Panel users sign in with email and password (Auth.js credentials provider, JWT session) or, when
configured, through Google or GitHub. A stolen or guessed password is enough to reach every
organization the person belongs to, and a platform administrator's password reaches every tenant.
Per-project MFA for the *end users of a tenant* already exists (`GOTRUE_MFA_*`); this ADR is about
the people who sign in to the panel itself.

## Decision

**TOTP (RFC 6238, SHA-1, 6 digits, 30 s step), optional per account, enrolled from `/account`.**

- **Storage, on `users`:** `totp_secret` (AES-256-GCM, key derived from the Auth.js secret with a
  fixed context label), `totp_enabled_at`, `totp_last_step` (replay guard) and
  `totp_recovery_hashes` (HMAC-SHA-256 of each unused recovery code). No new table, so the grants
  of the sign-in and request roles (`prisma/rls`) do not change. A secret with no
  `totp_enabled_at` is a pending enrolment and is never used to sign anyone in.
- **No new dependency.** HOTP/TOTP is 30 lines over `node:crypto`; it is tested against the RFC 6238
  vectors.
- **Sign-in:** the password is checked first, so the response never says whether an address has MFA
  unless the password was right. With MFA on and no code the credentials provider answers
  `mfa_required`; the login page then asks for the code. A wrong code answers `invalid_mfa_code`.
  The existing per-e-mail login throttle (5 attempts per 15 minutes) already counts every attempt
  before the password is checked; it is now forgiven only after the second factor passed, not
  after the password alone. A known password therefore buys at most 5 code guesses per window
  (and one code is a 1-in-333 333 guess per try), not an unlimited number.
- **Single use:** a TOTP step is accepted once (`UPDATE ... WHERE totp_last_step < $step`), a
  recovery code is accepted once (`array_remove ... WHERE $hash = ANY(...)`). Both are one
  conditional statement, so two parallel requests with the same code cannot both succeed.
- **OAuth:** an identity provider cannot be asked for our code. A sign-in through Google or GitHub
  that resolves to an account with MFA enabled is **refused** (`mfa_required`), judged on all three
  ways Auth.js can resolve the account (e-mail match, linked provider account, adapter user id).
  Accounts without a password cannot enrol, so nobody is locked out of their only way in.
- **Management:** enrol (current password), confirm with a code (returns 10 recovery codes once),
  disable and regenerate recovery codes (current password **and** a code). Each is audited
  (`account.mfa.*`), never with a secret or code in the metadata.
- **Fails closed:** with no Auth.js secret configured enrolment is refused; a secret that cannot be
  decrypted (rotated key) fails the code check rather than skipping MFA.

## Consequences

- Rotating the Auth.js secret makes enrolled secrets **and** recovery codes unusable: both are
  keyed from it (the recovery codes are HMACs, so a stolen database alone cannot be used to guess
  the 50-bit codes offline). Affected users cannot sign in until an operator clears the four columns
  for them and they enrol again. Operators recover a locked-out user with
  `UPDATE users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = NULL,
  totp_recovery_hashes = '{}' WHERE email = '...'`.
- Sessions are JWTs and cannot be listed or revoked per device: enabling MFA does not end sessions
  that already exist. Out of scope here.
- A password reset does not bypass MFA: the next sign-in still asks for a code.
- Not in this change: WebAuthn/passkeys, enforcing MFA for an organization, QR rendering (the
  setup key and the `otpauth://` URI are shown instead).
