# Account deletion request (server side, for Eeshan to review)

Status: **written, not deployed.** Nothing here has been applied to the live Supabase project. Until it is
deployed, the app's "Ask to delete my account" button says plainly that the request could not be sent and how to
ask another way (Report a problem, with the account's email). That path is tested in
`scripts/test_signin_optional.js`.

## What the app sends
`POST https://<project>.supabase.co/functions/v1/request-account-deletion` with the user's own access token
(`Authorization: Bearer ...`), the publishable key as `apikey`, and the body `{"confirm": true}`. The app only
sends it after the user opens the deletion screen, reads what is deleted and what stays, and ticks
"I understand this can't be undone".

## What the function does (`index.ts`)
1. Finds the user from the caller's token (never from the request body), so a user can only delete themselves.
2. Records the request in `account_deletion_requests` (user id and time, no email).
3. Deletes the user's `device_commands` and `devices` rows as that user (row-level security limits it to their rows).
4. Deletes the account with the admin API (`auth.admin.deleteUser`): email, password hash, sessions.
5. Marks the request completed and replies `{"status":"deleted"}`. The app then signs out on that computer.

Nothing on any computer is deleted: protection, scans, quarantine, reports and settings stay.

## Deploy steps
1. Review `index.ts` and `schema.sql`.
2. Check the real owner column of `devices` and `device_commands` (the `device_sync` migration). If they reference
   `auth.users` with `ON DELETE CASCADE`, step 3 above is a safety net; if not, consider the optional SQL at the
   end of `schema.sql`.
3. Apply `schema.sql` in the SQL editor (or as a migration).
4. Create the function: `supabase functions new request-account-deletion`, replace its `index.ts` with this one,
   then `supabase functions deploy request-account-deletion`. Keep JWT verification on (the default).
   `SUPABASE_URL`, `SUPABASE_ANON_KEY` and `SUPABASE_SERVICE_ROLE_KEY` are provided to functions by Supabase;
   the service role key must never go into the app or this repository.
5. Test with a throwaway account: sign in in the app, Computers page, "Ask to delete my account", tick, send.
   Expect "Your account and its list of computers were deleted" and the account gone from Authentication > Users.

## Password reset email (related, F2)
The app asks Supabase for the standard reset email (`POST /auth/v1/recover`) and then lets the user type the
code from that email with a new password (`POST /auth/v1/verify` with `type: "recovery"`, then
`PUT /auth/v1/user`). The default Supabase "Reset Password" email only contains a link, not a code. To make the
in-app step work, add the code to the template (Authentication > Email Templates > Reset Password), for example:

```
<p>Your The Nex reset code: <b>{{ .Token }}</b></p>
<p>Type it in The Nex with your new password. If you did not ask for this, ignore this email.</p>
```

Until that is done, the reset email arrives but has no code, and the link in it opens the project's Site URL,
which has no "choose a new password" page today.
