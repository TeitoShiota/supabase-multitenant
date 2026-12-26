# Off-box backup copy: Ansible template (NOT RUN)

A template for the production role. It is **not applied by anything in this repo** and must not be
run from here: copy it into the infra repo, review, and let the pipeline apply it.
Everything is variables; no hostname, key or secret is written in these files.

Two halves:

| Play | Host group | Does |
| --- | --- | --- |
| `smt_backup_target` | the receiving box (e.g. the backup server) | creates the backup user, locks its key to `rrsync` on one directory (write-once: `-wo -no-del -no-overwrite`), creates the directory |
| `smt_backup_source` | the box that runs the panel | installs the private key and `known_hosts` (0600/0644, root-owned) and writes the `BACKUP_OFFSITE_*` env file the panel container loads |

Rules the role keeps:

* The private key is **never** in the repo or a variable file. `smt_backup_key_src` is a path to a
  file on the Ansible controller that the pipeline gets from the secret store (OpenBao); the task
  copies it with `no_log: true`.
* The key is generated once, per source box, with a passphrase-less ed25519 pair, and is useful
  only against the one target directory (forced `rrsync -wo -no-del -no-overwrite`, `restrict`,
  from=<source IP>).
* Host keys are verified: `smt_backup_known_hosts_line` is the target's host key line, taken from
  a trusted channel, not from `ssh-keyscan` at deploy time.
* Backups are **write-once** for the source. `-wo` alone is not enough (measured against rrsync
  3.5.2: a source holding that key could `rsync --delete` every backup away and overwrite a
  finished dump with 10 bytes). `-no-del` refuses deletes and `-no-overwrite` refuses replacing an
  existing file, so a compromised panel host can add backups but cannot read, delete or replace
  older ones. `-no-overwrite` needs **rrsync from rsync >= 3.3** on the target; the role does not
  install it, check `rsync --version` there first (an older rrsync refuses the option and every
  copy fails).
* `rrsync` resolves every path relative to the directory it is locked to. The source therefore
  writes `BACKUP_OFFSITE_RSYNC_PATH=/` (`smt_backup_rsync_path`), not `smt_backup_target_dir`;
  with the directory repeated, files land in `<dir>/<dir>/<slug>/`.
* Write-once also means a re-sent file is refused, never replaced: the panel never overwrites, and
  it does not use `--partial`, so an interrupted copy leaves only rsync's hidden temp file and the
  retry sends the file again in full.

Check before applying anywhere: `ansible-playbook --syntax-check site.yml`, then `--check --diff`
against the real inventory, in that order, with a human present.
