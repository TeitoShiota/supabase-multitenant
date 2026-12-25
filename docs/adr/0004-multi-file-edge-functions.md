# ADR-0004 — Multi-file edge functions and a project-level `_shared` folder

**Status:** Proposed — 2026-12-24
**Related:** #149 (edge functions from the panel), `src/lib/edge-functions.ts`

## Context

The panel stores an edge function as one file, `volumes/functions/<name>/index.ts` (max 512 KiB),
sent as JSON `{ name, source }`. Real applications do not fit that: the layout `supabase functions
deploy` expects is a function folder plus a shared folder next to it,

```
supabase/functions/
  _shared/cors.ts
  _shared/auth.ts
  hello/index.ts          import { cors } from '../_shared/cors.ts'
  hello/lib/format.ts     import { fmt } from './lib/format.ts'
```

A typical app has about 75 functions, most of which import from `../_shared/`. The edge
runtime's `main` router starts a worker with `servicePath = /home/deno/functions/<name>`, and Deno
resolves relative imports on disk, so `../_shared/x.ts` works if (and only if) `_shared/` sits
beside the function folders under `volumes/functions/`.

## Decision

1. **Storage layout is the CLI layout.** Files live at
   `<project>/docker/volumes/functions/<name>/**` and `<project>/docker/volumes/functions/_shared/**`.
   `_shared` can never collide with a function: names must start with `[a-z0-9]`.
2. **Upload format is a `.tar.gz` request body** (`POST /api/projects/:id/functions?name=<fn>` for a
   function folder, `?shared=1` for `_shared`). The archive root is the folder's content, so
   `tar czf fn.tgz -C supabase/functions/hello .` works. The existing JSON `{ name, source }` path is
   unchanged. Multipart is not added: it would double the parsing surface for the same capability.
3. **The tar reader is ours, and strict**, instead of a dependency. It accepts regular files and
   directories only (ustar, GNU long names, pax paths) and rejects symlinks, hard links, devices,
   absolute paths, `..`, backslashes, NUL/control characters, duplicate or case-colliding paths, and a
   file that is also a directory. A tar is a trust boundary: the cheapest safe reader is the one that
   refuses everything it does not need.
4. **Limits.** Total uncompressed size defaults to 20 MiB (`FUNCTIONS_MAX_UPLOAD_BYTES`, clamped to
   1 KiB–64 MiB), file count 5000, path depth 16. The compressed body is bounded while it is read and
   decompression is capped, so a gzip bomb cannot exhaust memory. Next.js clones the body of every request
   that middleware matches and silently truncates the clone at 10 MiB, so the upload route is excluded
   from the middleware matcher (it checks the session and caps the body itself; on a Studio host the
   `x-studio-gateway` header still routes it through the middleware). The global
   `middlewareClientMaxBodySize` stays at its default, so no other route buffers more than 10 MiB
   before authentication. The route also rejects a body shorter than its `Content-Length`.
5. **Replace semantics.** Deploying a function folder replaces the whole folder (stale files from the
   last deploy disappear), like the CLI. `_shared` is **merged** by default, because one function's
   deploy must not delete files other functions import; `replace=1` wipes it first. Because the runtime
   serves any folder under `functions/` that has a root `index.{ts,js,mjs,tsx,jsx}`, an upload to
   `_shared` containing such a root file is refused (400), and a merge into a `_shared` that already
   holds one is refused (409, upload with `replace=1` to clear it); otherwise `/functions/v1/_shared`
   would be a public function running with the project's service-role env. Names that differ only by
   case or Unicode form are refused across the stored tree and the upload, not only inside one archive.
6. **Atomic swap.** The archive is extracted into a staging folder on the same filesystem, outside
   `volumes/functions/` (the router would serve a folder in there), then renamed into place. Failure at
   any step leaves the previous version in place and removes the staging folder. Writes per project are
   serialised.
7. **Worker refresh.** Replacing a function or touching `_shared` restarts the project's functions
   container, as replacing `index.ts` already does, because workers cache modules for up to a minute.

## Consequences

- Apps that follow the Supabase CLI layout deploy with one request per function plus one for `_shared`.
- The import map is still the project-wide `volumes/functions/deno.jsonc`; per-function `deno.json`
  is not honoured by the router and is out of scope here.
- Deploying a function whose `_shared` dependencies are missing succeeds and fails at request time,
  as with the CLI; the function logs show the import error.
- A tree upload (many functions in one archive) and API-token auth for this route are follow-ups.
