# Pangolin fallback for tenant hosts (design, nothing applied)

Card: SMT-11 (B4). Status: design only. Nothing here has been applied to ail-db-01, pxy-01 or
Pangolin. Plan A is the Traefik route the panel already writes per tenant (`<slug>.yml`, see
`docs/project-birth.md` §4). This is plan B: the same tenant hosts, published through the Pangolin
edge instead, if Traefik on the DB host is not an option.

## What has to be reachable

Each tenant owns one listener on the shared Envoy gateway (`smbt-shared-gateway`):

```
slot N -> in-container listener 8100+N -> published host port 11130+N      (N = 0..19, MAX_TENANTS)
```

Hosts per tenant (`src/lib/tenant-gateway.ts`):

| host | goes to | notes |
|---|---|---|
| `<slug-without-timestamp>.<base>` (API) | tenant listener `11130+N` | Envoy picks the tenant by `Host`, so the original host must reach it |
| `<slug>-studio.<base>` (Studio) | panel `:3000` | needs the header `X-Studio-Gateway: /gateway/studio/<slug>` (panel middleware rewrites on it) |
| custom API domain (optional, #152) | same listener `11130+N` | the listener only accepts it once the panel synced the tenant's `customDomains` |
| custom Studio domain (optional) | panel `:3000` + same header | |

So plan B is **one Pangolin HTTP resource per host**, not one per tenant: 2 per tenant plus 1 per
custom domain. 20 tenants is at most 40 resources plus customs.

## Finding 1: the gateway is published where Pangolin cannot reach it

`docs/project-birth.md` creates the gateway with `-p 10.0.2.1:11130-11149:8100-8119`. `10.0.2.1` is
the Docker-side address Traefik would use; the Pangolin box (`pxy-01`) reaches ail-db-01 only over the
vLAN (`10.125.0.100`, from `10.125.0.50`). A target `10.125.0.100:11130` therefore refuses the
connection today. The gateway has to be recreated with a second publish:

```
-p 10.0.2.1:11130-11149:8100-8119 -p <vlan-ip>:11130-11149:8100-8119
```

Keep the first one: the panel's own Studio proxy and the plan-A router both use `10.0.2.1`.
Recreating the gateway is a platform-wide outage for every tenant (see `project-birth.md`), so it
needs a window, and the admin directory must exist first (`chown 101:101`, `chmod 700`).

**Docker ignores ufw for published ports.** The existing rule allows the Pangolin vLAN IP to any port
on eth1, but a published port is reachable through the `DOCKER-USER`/nat path regardless of ufw. Before
calling this done, probe `<vlan-ip>:11130` from a vLAN host that is not `pxy-01` and from the internet
(expect refused/timeout), same caveat as `supabase-pangolin-setup.md` Part 5.

## Finding 2: domain verification checks the panel's address, not the edge's

`verifyDomain()` (`src/lib/traefik.ts`) marks a **project's** custom domain `verified` when it resolves
to an address the panel host resolves to (`AUTH_URL`/`NEXTAUTH_URL`). Two cases break that:

1. **Cutover or fallback window.** Customers point at plan A's address (ail-db-01 public IP) and, after a
   fallback, at the Pangolin edge IP. Only the panel host's address verifies, so one of the two
   always shows `failed`.
2. **Panel host is not on the edge customers use.** The check says nothing about where tenant traffic
   actually enters.

If the panel URL already resolves to the Pangolin edge (`panel.infra.ailaering.dk` -> `pxy-01` today),
case 1 does not occur once all traffic is on Pangolin, and the patch is not required for a steady
state. It is required for the dual-edge window.

### The patch (in this branch, upstreamable)

New optional env `PLATFORM_EDGE_ADDRESSES`: comma/space separated IPv4 addresses. When it holds at
least one usable address, those are the "expected" addresses for a **tenant** custom domain (a
project's custom API or Studio domain: shown in the DNS instructions and used for `verified`);
otherwise behaviour is unchanged.

- **Scope: tenant domains only.** `verifyDomain(domain, 'tenant')` is what `api/projects/[id]/domain`
  calls (GET and PUT, API and Studio domain). The panel's own custom domain
  (`api/settings/panel-domain`, via `verifyDomainDNS`) keeps the `'panel'` default and is still checked
  against the panel host, because it is served where the panel is. Tests:
  `tests/panel-domain-route-edge.test.ts` (panel path) and `tests/domain-route-edge.test.ts` (tenant
  path and the CNAME hint).

- Accepts plain IPv4 only (private ranges are allowed, for LAN deployments). CIDR, IPv6, hostnames, `0.0.0.0`, loopback, link-local and
  multicast/reserved are dropped with a warning that never prints the value, so a typo cannot widen
  what counts as verified.
- At most 16 entries.
- With an explicit list the panel host is not offered as a CNAME target (it may not resolve to those
  addresses); the A records are shown.
- Replaces, does not add to, the panel-derived address. For the dual-edge window list both addresses.
- Tests: `tests/edge-addresses.test.ts` (30).

AIL value (AIL-only, never in the upstream commit). The Pangolin edge IP `159.195.150.39` is
**not** listed yet. While customer-owned domains on Pangolin are unresolved (see "Custom domains"
below), listing it would show a customer domain pointed at Pangolin as `verified` although nothing can
serve it. So today the value is plan A's address only (`159.195.44.86`), which is what the panel host
derives anyway; leave `PLATFORM_EDGE_ADDRESSES` unset until the dual-edge window. Add the Pangolin IP
in the same change that proves custom domains on Pangolin (rollout step 4), not before. The
platform-domain hosts (`<slug>.<base>`, `<slug>-studio.<base>`) are not verified through this setting
at all: they are not custom domains, so they work on Pangolin without it. Where it would go:
`ansible-multitenant`'s `docker-compose.yml.j2` panel environment. **Not applied.**

## Finding 3: tenant hosts must not hang off the infra SSO parent

The panel derives every tenant host from its own URL (`platformBaseDomain`: the parent of the panel's
host) and scopes the session cookie to that parent (`resolveCookieDomain`). With the panel at
`panel.infra.ailaering.dk` that gives:

- base domain `infra.ailaering.dk`, cookie domain `.infra.ailaering.dk`;
- API host `<slug minus timestamp>.infra.ailaering.dk`. A project named `notes` becomes
  `notes.infra.ailaering.dk`, which is the existing Notes resource; `panel` becomes the panel's own
  host; `pangolin` the dashboard host. A second Pangolin resource on the same host is a Terraform
  conflict at best and a hijack at worst;
- tenant-controlled content (edge functions, Studio) served under the parent that every infra
  service's SSO cookie is scoped to, so it can receive parent-scoped cookies and set cookies on
  siblings.

**Constraint:** tenant hosts need a dedicated base domain, not `infra.ailaering.dk`. The panel has no
separate tenant-domain setting, so this means serving the panel itself at `panel.<tenant-base>`
(for example `panel.smt.ailaering.dk`; the name is a proposal): `AUTH_URL`/`NEXTAUTH_URL` and
`AUTH_COOKIE_DOMAIN` move with it, the panel's cookie then scopes to `.smt.ailaering.dk` only, and
`<tenant-base>` is added to Pangolin as its own domain. Nothing in the panel changes for that.

Still needed inside the dedicated base, and **not done by the panel today** (no reserved-slug check
exists in `src/`): the names `panel` and `pangolin` and any other host Pangolin or the panel already
owns under that base must be refused. Until the panel refuses them, the Terraform side enforces it
(precondition in the sketch below), so a colliding project fails `plan` instead of replacing a host.
Open items for the panel, each a separate card and not part of this one: a reserved-name list for
project slugs, and unique API hosts per project (t_d3452ae9, see "Tenant-vs-tenant host collisions").

### Tenant-vs-tenant host collisions

A second class, independent of the reserved names: two tenants can be handed the same host.
`apiHostFor` drops the timestamp from the slug, so the API host is not unique per project:

- projects named `Demo` and `demo` both get `demo.<base>` (and hostnames are case-insensitive);
- a project named `<victim-slug>-studio` gets `<victim-slug>-studio.<base>` as its API host, which is
  exactly the victim's Studio host (`studioHostFor` = `<full slug>-studio`).

In plan B that puts two entries with the same `sub` into `smt_hosts`: a duplicate Pangolin resource at
best, a host routed to the wrong listener at worst. The Terraform precondition in the sketch requires
every `sub` in `smt_hosts`, API and Studio together and compared lower-case, to be unique, so it also
catches an API host equal to another entry's Studio host.

The panel side of the same bug is **pre-existing and separate**: in plan A the second project's router
write replaces the first project's router file, so the first tenant loses both hosts. Tracked as
**t_d3452ae9**; it is not part of this card. Until it is fixed, plan B's Terraform precondition is the
only thing that stops one tenant from taking another's host, so it must stay a hard failure.

### Collision check before every plan

Check the generated hosts against what Pangolin already holds under the base (`pangolin_resources` for
the domain) **before every `terraform plan`**, not only the first one: new tenants and new resources
appear between applies. Any API or Studio host that is already a resource, and any duplicate `sub` in
the map, is a stop.

## Pangolin resources (Terraform sketch, not applied)

In `infra-platform/terraform/pangolin`, a new `smt-tenants.tf` driven by one map. The panel is the
source of truth for slots (`GATEWAY_SLOT` in each project's env), so the map is copied from there and
checked for drift (below); never invent a slot.

```hcl
locals {
  smt_vlan_ip = "10.125.0.100"
  # A dedicated base domain registered in Pangolin, never infra.ailaering.dk (Finding 3). It must be
  # the parent of the panel's host, because the panel derives every tenant host from that.
  smt_base     = "smt.ailaering.dk"   # proposal
  smt_reserved = toset(["panel", "pangolin", "studio"])   # hosts the panel/Pangolin own under the base
  smt_tenants = {
    # The key MUST be the panel's full project slug (`p.slug`, the timestamped one the drift query
    # selects). It goes into X-Studio-Gateway, and the Studio route looks the project up by it.
    # api_sub is the slug without the timestamp; studio_sub is `<full slug>-studio`.
    # demo-1767225600000 = { slot = 0, api_sub = "demo", studio_sub = "demo-1767225600000-studio" }
  }
  smt_hosts = merge(
    { for k, t in local.smt_tenants : "${k}-api"    = { sub = t.api_sub,    port = 11130 + t.slot, studio = false, slug = k } },
    { for k, t in local.smt_tenants : "${k}-studio" = { sub = t.studio_sub, port = 3000,           studio = true,  slug = k } },
  )
}

resource "pangolin_resource" "smt" {
  for_each  = local.smt_hosts
  name      = "SMT ${each.key}"
  mode      = "http"
  subdomain = each.value.sub
  domain_id = local.domain_ids[local.smt_base]
  sso       = false   # tenant APIs authenticate with Supabase keys; SSO would break every client
  ssl       = true
  protocol  = "tcp"
  enabled   = true
  # Studio only: the panel middleware routes on this header.
  headers = each.value.studio ? [{ name = "X-Studio-Gateway", value = "/gateway/studio/${each.value.slug}" }] : []

  lifecycle {
    precondition {
      condition     = !contains(local.smt_reserved, lower(split(".", each.value.sub)[0]))
      error_message = "SMT tenant host collides with a reserved name; rename the project."
    }
    # Tenant-vs-tenant collisions (Finding 3): every sub is unique across API and Studio hosts, so
    # `Demo`/`demo`, and an API host equal to another tenant's Studio host, fail the plan.
    precondition {
      condition = (
        length(distinct([for h in values(local.smt_hosts) : lower(h.sub)])) == length(local.smt_hosts)
      )
      error_message = "Two SMT tenant hosts share a subdomain; rename one of the projects (Finding 3)."
    }
  }
}

resource "pangolin_target" "smt" {
  for_each    = local.smt_hosts
  resource_id = pangolin_resource.smt[each.key].id
  site_id     = local.site_ids["<the site panel.infra uses>"]
  ip          = local.smt_vlan_ip
  port        = each.value.port
  method      = "http"

  # Same explicit hc_* block as terraform/pangolin/main.tf: Pangolin applies no defaults on create,
  # needs a hostname whenever checks are on, and Newt never reports healthy with hc_port null.
  # The probe's Host header is hc_hostname. The tenant listener picks its virtual host by Host, so a
  # probe sent with Host=<ip> (main.tf's pattern, `hc_hostname = each.value.ip`) gets 403 RBAC from
  # the listener (tests/gateway.test.ts, the internalAuthorities comment in gateway.ts), the single
  # target goes unhealthy and the resource goes offline. So the hostname is the tenant's own host.
  hc_enabled             = true
  hc_mode                = "http"
  hc_scheme              = "http"
  hc_hostname            = "${each.value.sub}.${local.smt_base}"   # API or Studio host, not the IP
  hc_port                = each.value.port
  hc_path                = each.value.studio ? "/auth/login" : "/auth/v1/health"
  hc_method              = "GET"
  hc_status              = each.value.studio ? 200 : 401   # API answers 401 without a key: listener is up
  hc_follow_redirects    = false   # Studio /auth/login must answer 200 itself, not be redirected
  hc_interval            = 30
  hc_unhealthy_interval  = 10
  hc_timeout             = 5
  hc_healthy_threshold   = 1
  hc_unhealthy_threshold = 3   # one blip must not take the endpoint offline
}
```

`hc_hostname` is the one deliberate difference from `main.tf`. Whether Newt sends `hc_hostname` as the
`Host` header for a target that is an IP is **unverified** (it is what `main.tf`'s aggw note
describes: the probe's Host is the configured hostname/IP). Test with one tenant before the rest; if
the probe still arrives with the IP as Host, fall back to a health path the listener answers on any
Host or turn checks off for those targets rather than leave them permanently unhealthy.

Open attributes to confirm on the live Pangolin before the first apply (the provider docs list
`headers`, `set_host_header`; I could not test them): the original `Host` is forwarded unchanged (do
not set `set_host_header`, the tenant listener matches on it), and the static header **replaces** a
client-supplied `X-Studio-Gateway` rather than appending.

### Custom (customer-owned) domains

A customer domain needs a Pangolin domain record before a resource can use it, and a certificate
Pangolin can issue for it. That depends on the domain type Pangolin supports on the self-hosted
edge for names we do not control. **Unresolved:** I have not confirmed that a self-hosted Pangolin can
serve and issue certificates for an arbitrary customer apex via per-host resources. If it cannot,
custom domains stay on plan A (Traefik, per-host ACME) and plan B carries only platform-domain hosts.
Decide this with a live test before promising custom domains on the fallback.

## Wildcard instead of per-host resources

One wildcard resource cannot work, because the target port differs by slot. The alternative is a
small host-dispatch proxy on ail-db-01 (what plan A's router file already is) behind one Pangolin
resource. That is plan A again, so it is not described further.

## Drift check

Resources are derived from `GATEWAY_SLOT`, so a slot that moves (a deleted and recreated project reuses
the lowest free slot) silently sends a host to another tenant's listener. Envoy rejects a host that is
not that tenant's, so the symptom is a 403/404, not a data leak, but only while the listener accepts its
own hosts. Before each `terraform plan`, compare the map with the panel:

```
docker exec <panel-metadata-db> psql -U supabase_multitenant -At -c \
  "select p.slug, e.value from projects p join project_env_vars e on e.\"projectId\"=p.id and e.key='GATEWAY_SLOT' order by e.value::int"
```

(run on ail-db-01 by hand; table and column names are from `prisma/schema.prisma`, the database and
container names are not verified here). Any difference is a stop.

## Rollout order (when approved)

0. Dedicated tenant base domain decided and the panel served under it (Finding 3); collision check
   of the generated hosts against Pangolin's existing resources is clean. Nothing below starts before.
1. Window agreed. Recreate the gateway with the second publish; run
   `docs/project-birth.md` "Diagnosing a tenant that answers 502" against `10.0.2.1` and `<vlan-ip>`.
2. Probe port exposure from a non-Pangolin vLAN host and from outside.
3. `terraform plan` for one tenant first, check `Plan: N to add` equals the resource count written
   (never target from memory, see the `ail-pangolin-edge` rollout notes), apply, wait ~90 s for the
   certificate, then `curl` the API host (expect 401) and Studio host (307 to `/auth/login`).
4. Only after a live test shows a customer-owned domain is served and certified through Pangolin
   (otherwise skip this step and leave the setting unset): dual-edge window, set
   `PLATFORM_EDGE_ADDRESSES` to both edge IPs, recreate the panel, confirm a project's domain page shows
   `verified` for a domain on either IP and the panel's own domain check is unchanged.
5. Repeat per tenant. Roll back by deleting that tenant's resources; plan A is untouched throughout.

## What this card did not do

- No Terraform, Ansible, ufw or Pangolin change; no live test against Pangolin (not available in a
  builder session). Every "confirm on the live Pangolin" item above is unverified.
- No change to how the panel writes plan-A router files.
- No `scripts/e2e-platform.py` step: the patch adds no platform capability, only the expected-address
  source for an existing check.
