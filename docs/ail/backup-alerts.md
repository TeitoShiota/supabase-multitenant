# Backup failure alerts on ail-db-01

AIL-only. The generic mechanism is in `docs/backups.md` ("Status and failure alerts"); this page
only says how this deployment sets it up.

## Channels

| Channel | Where it goes | How |
| --- | --- | --- |
| Zulip `#alerts-infra` | the `alerts-infra` stream | `BACKUP_ALERT_WEBHOOK_URL` = the stream's Slack-compatible incoming webhook, `BACKUP_ALERT_WEBHOOK_FORMAT=text` |
| Email `infra@ailaering.dk` | the shared infra mailbox | `BACKUP_ALERT_EMAIL_TO=infra@ailaering.dk`, sent through the platform SMTP account (`PLATFORM_SMTP_*`, Resend) |

## Secrets

The webhook URL carries a key, so it is a secret like any other: it lives in OpenBao and reaches the
panel's environment file through the existing secret pull, never in this repo, a note or a ticket.
`PLATFORM_SMTP_PASS` is the Resend key and follows the same path. The mail domain's SPF has to list
Resend for the mail to pass; check that before relying on the email channel.

## Prove it before a backup fails

```bash
# platform API token with the admin scope, from the usual token file
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" https://<panel>/api/platform/backups/alert-test
# {"delivered":true,"webhook":"ok","email":"ok"}
```

One call per 30 seconds. A channel that answers `failed` is explained in the panel log
(`[backup-alerts] ...`), which never contains the webhook URL.
