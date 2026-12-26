# Authentication

Three ways in: **email + password**, **Google**, and **GitHub**. The last two are
optional and appear on the sign-in screen only when they are configured.

## The rule that governs all of them: this panel is invite-only

Registration is closed after the first (bootstrapping) account. New people arrive
by invitation:

- **Email + password** — someone can only register if a live invitation exists for
  their exact address (`POST /api/auth/register`).
- **OAuth** — a Google or GitHub sign-in is **refused unless the address already
  has an account here or holds a live invitation** (`src/lib/oauth.ts`, enforced in
  the `signIn` callback).

This gate is not optional decoration. Without it, a bare OAuth provider would turn
an invite-only panel into a public one: Auth.js and its Prisma adapter create an
account for anyone who completes the provider's flow.

### Why the gate also checks verification

The providers are configured with email-matching account linking enabled, so that
an existing user can sign in with Google or GitHub instead of a password. That is
only safe if the provider vouches for the address — otherwise someone could
register an unverified address equal to a real user's and attach their OAuth
identity to that account.

| Provider | Reports `email_verified`? | How the gate decides |
|---|---|---|
| Google | Yes | `true` required. An explicit `false` is always refused. |
| GitHub | No | Falls back to our own record: the address must exist here *and* be verified in the panel, or carry a live invitation. |

"Not reported" is never treated as "verified".

## Enabling Google

1. **Google Cloud Console** → *APIs & Services* → *OAuth consent screen*. Fill it in
   and publish it (an app in "Testing" only accepts listed test users).
2. *Credentials* → **Create credentials** → *OAuth client ID* → *Web application*.
3. **Authorised redirect URI** — this must match exactly:

   ```
   https://<your-panel-domain>/api/auth/callback/google
   ```

4. Copy the client ID and secret into the panel's environment and restart:

   ```bash
   AUTH_GOOGLE_ID="....apps.googleusercontent.com"
   AUTH_GOOGLE_SECRET="GOCSPX-..."
   ```

That is the whole setup. The "Continue with Google" button appears as soon as both
values are present, and disappears if either is removed.

## Enabling GitHub

Same shape. GitHub → *Settings* → *Developer settings* → *OAuth Apps* →
*New OAuth App*, with the callback URL:

```
https://<your-panel-domain>/api/auth/callback/github
```

```bash
AUTH_GITHUB_ID="..."
AUTH_GITHUB_SECRET="..."
```

## Refusals are explained, not silent

A refused OAuth sign-in redirects back to the sign-in screen with a reason, taken
from a fixed set of codes (`no_email`, `email_unverified`, `invite_only`,
`provider_unverified`, `mfa_required`) that map to sentences in the login page. The server never
sends free text.

## Two-factor sign-in (TOTP)

Optional per account, set up under **Account → Two-factor sign-in**; the design is in
[ADR-0005](adr/0005-panel-totp-mfa.md). Any authenticator app works (6 digits, 30 s). Turning it on
prints 10 single-use recovery codes, once.

- After a correct password the sign-in page asks for a code; a recovery code works in the same field.
- A code works once. Guessing is limited by the per-email sign-in limit (5 per 15 minutes).
- Turning it off or making new recovery codes needs the password **and** a code.
- Google and GitHub sign-ins that reach an account with two-factor on are refused
  (`mfa_required`): a provider cannot supply the code. Use the password and code.
- The setup key and the recovery codes are both keyed from `AUTH_SECRET`. **Changing `AUTH_SECRET`
  makes enrolled keys and recovery codes unusable** (recovery codes are HMACs, so a stolen database
  alone cannot be used to guess them). Those users cannot sign in until an operator clears the
  columns, after which they enrol again:
  `UPDATE users SET totp_secret = NULL, totp_enabled_at = NULL, totp_last_step = NULL,
  totp_recovery_hashes = '{}' WHERE email = '…';`
- Enrolment is refused while no `AUTH_SECRET` is configured.

## Audit-log export

On **Audit log → Export for an audit**, or `GET /api/organizations/<orgId>/audit/export`
(`audit:read`, same as the viewer). Query: `format=csv|json` (default csv), `from=` (inclusive) and
`to=` (exclusive) as `2026-12-01` or `2026-12-01T10:00:00Z`, `action=` prefix such as `member.`.
Newest first, at most 10,000 entries; a cut-short file says so (`truncated` in JSON, header
`X-Audit-Truncated: true`) and a narrower date range gets the rest. It shows the same redacted
entries as the viewer, spreadsheet formulas in cells are neutralised, and each export is itself
logged as `audit.export` with the filter and row count.

## Password reset

`/auth/forgot-password` issues a single-use, one-hour token; only its sha256 hash is
stored, and redeeming one invalidates every other outstanding token for that
account. The request endpoint answers with one neutral sentence whatever happens, so
it cannot be used to discover which addresses exist.

**While no mail transport is configured** the API returns the link instead of
emailing it, and the screen labels it "shown once". That trades away enumeration
resistance — a link coming back reveals the address exists. Setting `SMTP_HOST`
(or `RESEND_API_KEY`) flips the response to `delivery: "email"` and stops returning
links, with no other change.

## Known limitation

Sessions are JWTs, so a password reset does **not** sign other devices out. Closing
that needs a session version on the user, tracked in issue #76. The reset screen
says so plainly rather than implying otherwise.
