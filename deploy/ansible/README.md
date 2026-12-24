# Off-box backup copy: Ansible template (NOT RUN)

A template for the production role. It is **not applied by anything in this repo** and must not be
run from here: copy it into the infra repo, review, and let the pipeline apply it.
Everything is variables; no hostname, key or secret is written in these files.

Two halves:

| Play | Host group | Does |
| --- | --- | --- |
| `smt_backup_target` | the receiving box (e.g. the backup server) | creates the backup user, locks its key to `rrsync` on one directory (write-only: `-wo`), creates the directory |
| `smt_backup_source` | the box that runs the panel | installs the private key and `known_hosts` (0600/0644, root-owned) and writes the `BACKUP_OFFSITE_*` env file the panel container loads |

Rules the role keeps:

* The private key is **never** in the repo or a variable file. `smt_backup_key_src` is a path to a
  file on the Ansible controller that the pipeline gets from the secret store (OpenBao); the task
  copies it with `no_log: true`.
* The key is generated once, per source box, with a passphrase-less ed25519 pair, and is useful
  only against the one target directory (forced `rrsync -wo`, `restrict`, from=<source IP>).
* Host keys are verified: `smt_backup_known_hosts_line` is the target's host key line, taken from
  a trusted channel, not from `ssh-keyscan` at deploy time.
* Backups are write-only for the source: a compromised panel host cannot read or delete older
  backups on the target.

Check before applying anywhere: `ansible-playbook --syntax-check site.yml`, then `--check --diff`
against the real inventory, in that order, with a human present.
