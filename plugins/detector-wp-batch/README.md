# detector.wp_batch

Bans addresses that call the WordPress REST batch endpoint (`/wp-json/batch/v1`,
`?rest_route=/batch/v1`) without being the editor. The endpoint is the entry
point of the 2026 unauthenticated core exploit chains; only the block / site
editor of a logged-in user needs it.

URL rules in the web server are bypassed by percent-encoding the route or by
sending `rest_route` in the POST body. The detector reads the access log and
recognises both: WordPress answers a batch call with `207 Multi-Status`.

| rule | request | `/wp-admin/` Referer |
|---|---|---|
| encoded | decoded target names the route, the raw one does not (any status) | ignored |
| hidden | `POST` answered 207, URL names no batch route | ignored |
| guard | answered 418 by the `wp-guard` mu-plugin | editor budget |
| visible | raw target names the route (any method, any status) | editor budget |

One matching request bans the source (IPv4 /32, IPv6 /64) for 24 h. Requests
with a `/wp-admin/` Referer are only counted: more than `editor_max_requests`
per `window_secs` fire too, because the header can be forged.

## Limits

* A site whose `Referrer-Policy` strips the path (`origin`, `strict-origin`,
  `no-referrer`) hides the editor from the detector: whitelist the editors or
  list the vhost in `ignore_vhosts`.
* Applications that answer anonymous POSTs with 207 must be covered by
  `ignore_paths` (default: `/api/`, `/wp-json/wc/store/`, `/remote.php/`,
  `/dav/`) or `ignore_vhosts`.
* The first request is always served; blocking it is the job of the web server
  or of the mu-plugin.

## Configuration

```yaml
- id: detector.wp_batch
  config: {}
```

All keys with their defaults are in `schema.json`.
