# Restore drill

`scripts/ail-restore-drill.sh --dir <backups>/<slug>` restores the newest dump into a throw-away
Postgres container (no network, removed on exit), verifies the manifest, applies the roles, and
compares the number of tables per schema with the dump's table of contents (and with the live
database via `--source <slug>-db`). Exit 0 = pass.


Run it under the preview lock when anything else on the host uses Docker:

```bash
flock /home/lasse/.hermes/smt-preview.lock scripts/ail-restore-drill.sh --dir <backups>/<slug> --source <slug>-db
```

It never prints dump or roles content, refuses a dump whose sha256 no longer matches its manifest,
and fails if the roles file does not apply or a schema's table count differs.

Vault secrets restore as ciphertext: they decrypt only with the source container's
`pgsodium_root.key`, which is not part of any backup. Back that key up separately.
