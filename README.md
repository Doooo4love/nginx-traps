# nginx-traps

An nginx config that passes `nginx -t` can still be quietly
wrong in ways that only show up in production. Somebody set
the security headers once in the `server` block, the way
every guide shows, and then a `location` needed a
`Cache-Control` of its own. `add_header` inheritance is
all-or-nothing, so that one header silently dropped
`X-Frame-Options` and `X-Content-Type-Options` from every
response on that route, and nobody noticed until a scanner
did. Somebody else wrote `location /static` with
`alias /var/www/static/;`, one trailing slash short. A
request for `/static../secret.txt` matches the prefix, the
remainder `../secret.txt` is appended to the alias, and
nginx serves a file outside the static root, because
`static..` is a single path segment that URI normalization
never collapses. A third config put `try_files` inside an
`if`, not knowing that `if` inside a `location` builds an
implicit location of its own, so the directives inside it
do not run where they were written. A fourth proxied an API
with `proxy_pass http://backend/;` and spent an afternoon
on backend 404s, because the trailing slash is a URI part
and strips the location prefix, while
`proxy_pass http://backend;` forwards the original URI
whole. None of these make the configuration invalid. All of
them make `nginx -t` print "test is successful".

The quieter versions are everywhere once you look.
`auth_basic` on a plain-HTTP server sends credentials
base64-encoded, which is to say in the clear, on every
request. A `stub_status` location with no `allow`/`deny`
fence hands connection counters to anyone who asks. A PHP
location without `try_files $uri =404;` lets
`/uploads/avatar.jpg/evil.php` execute an uploaded image as
code when `cgi.fix_pathinfo` is on, which is the PHP
default. `client_max_body_size` defaults to 1m, so the
first real upload dies with a 413 that looks like an
application bug. `proxy_set_header` in a location drops
the `Host` and `X-Forwarded-For` set at server level, for
the same all-or-nothing reason as `add_header`. Two
servers claiming the same `server_name` on the same port
get a warning at startup that scrolls past, and the second
one never receives the traffic its name suggests. A
redirect built on `$uri` loses the query string. A
`log_format` that records `$http_authorization` writes
working credentials into every log aggregator downstream.

nginx-traps reads a config file statement by statement,
tracking blocks and directives (comments are handled, and
braces inside quoted strings, `${variables}` and regex
quantifiers are not mistaken for structure), and flags the
shapes that produce those bugs, explaining in plain English
what nginx actually does with the configuration and what to
write instead: repeat the security headers or move them,
match the trailing slashes, use `try_files` or a named
location instead of `if`, set the `Host` header on purpose.
Point it at files, a directory, or stdin. Standard-library
Python 3.9+, no dependencies, and in particular no nginx
binary and no config parser library: the scanner is
block-aware and deliberately narrow, which the limitations
below are honest about.

This complements `nginx -t`, gixy and nginxconfig.io; it
does not replace them. `nginx -t` is the authority on
whether a config loads at all, and you should run it on
every change. gixy does deeper security analysis over a
full config tree, following includes. nginxconfig.io
generates a sane starting config so you inherit fewer of
these traps in the first place. What this gives you is a
zero-install pass that runs anywhere Python runs, with no
downloads and no configuration, that puts the security
traps and the correctness traps in one list: the public
`stub_status` and the weak TLS protocol next to the
`add_header` inheritance drop, the redirect that loses the
query string, the conflicting `server_name`. Detection is
shape-based and per-file: `include` files are not followed,
so a safeguard defined in an included snippet is not seen,
and a `limit_req` zone defined in another file looks
undefined here. A matched pair of trailing slashes, a
`try_files $uri =404;` guard in front of PHP-FPM, and a
`stub_status` location fenced in with `allow`/`deny` are
left alone, because all of those are fine.

It's not on PyPI. Install it from GitHub:

```bash
pip install git+https://github.com/Doooo4love/nginx-traps
nginx-traps /etc/nginx/nginx.conf
```

Or clone it and run from the checkout:

```bash
git clone https://github.com/Doooo4love/nginx-traps
cd nginx-traps
python3 -m nginx_traps examples/nginx.conf
```

## What it looks like

There's a deliberately trap-laden config in `examples/`.
Checking it (output trimmed) gives:

```console
$ nginx-traps examples/nginx.conf
...
examples/nginx.conf:50:13: error NG007 alias-path-traversal: location /static has no trailing slash but alias /var/www/example/static/ does: this is the off-by-slash path traversal. A request for /static../secret.txt matches the prefix, the remainder ../secret.txt is appended to the alias, and nginx serves a file outside /var/www/example/static/. Add the trailing slash to the location (location /static/) so the prefix can only match whole path segments
...
examples/nginx.conf:126:9: error NG040 fastcgi-php-path-info: location ~ \.php$ passes to PHP-FPM with no try_files $uri =404; guard: with cgi.fix_pathinfo enabled (the PHP default), a request like /uploads/avatar.jpg/evil.php makes PHP execute the uploaded image as code, the classic nginx/PHP path-info hole. Add try_files $uri =404; so only files that really exist reach PHP-FPM, and set cgi.fix_pathinfo=0 in php.ini
...
examples/nginx.conf:157:13: warning NG004 add-header-inheritance-drop: add_header in location /app/ drops the security headers set at the parent level inherited from server example.com: add_header inheritance is all-or-nothing, so defining any add_header here discards every parent one that is not repeated. Repeat X-Frame-Options, X-Content-Type-Options here, or move the shared headers into an included snippet used at both levels
...
nginx-traps: 1 file(s), 13 error(s), 27 warning(s), 25 info
```

The example triggers 50 of the 53 rules. The three it does
not are the structural checks (unbalanced braces or a
missing semicolon, a main config with no `events` block,
and a duplicated singleton directive like two `root` lines
in one block), which would make the file unloadable rather
than merely trap-laden.

## Usage

```bash
nginx-traps nginx.conf                    # one file
nginx-traps nginx.conf sites/app.conf     # several
nginx-traps /etc/nginx/                   # a directory: *.conf, recursively
nginx-traps - < nginx.conf                # stdin
nginx-traps --format json nginx.conf      # machine-readable findings
nginx-traps --min-severity warning /etc/nginx/   # drop the info findings
nginx-traps --select NG004,NG007 nginx.conf      # only these rules
nginx-traps --ignore autoindex-on nginx.conf     # everything but this one
nginx-traps --list-rules                  # every code, slug and severity
```

Findings print as `file:line:col: severity CODE rule-id:
explanation`, followed by a one-line summary. Rule codes
(`NG004` and friends) are stable, so a CI baseline can key
on them even if a message is reworded later. `--select` and
`--ignore` take comma-separated codes or slugs; `--ignore`
is applied after `--select`. Exit codes: 0 if everything is
clean (info findings don't count), 1 if any warning or
error trap was found, 2 for usage problems and unreadable
files. `--min-severity`, `--select` and `--ignore` filter
findings before counting, so filtered-out findings do not
affect the exit code either; `--min-severity error` in CI
and the full run locally is a reasonable split. Directory
scans skip `.git`, `__pycache__`, `venv`/`.venv` and
friends. Only `*.conf` files are picked up in a directory,
so extensionless files in `sites-enabled/` need to be named
explicitly or scanned through the directory that holds
their `.conf` counterparts; any file named on the command
line is scanned whatever it is called.

There is also a small library API if you want findings in
your own tooling:

```python
from nginx_traps import scan_text, scan_file, RULES

for finding in scan_file("nginx.conf"):
    print(finding.code, finding.severity, finding.message)
```

## What it checks

| Code | Rule | Severity | What it catches |
| --- | --- | --- | --- |
| `NG001` | `invalid-nginx-structure` | error | Unbalanced braces, a directive not terminated by `;`, or a stray `}`: nginx refuses to load the config at all |
| `NG002` | `if-in-location` | warning | `if` inside a `location` with only `return` / `rewrite ... last` inside: the reliably safe patterns, but still an implicit location waiting to surprise the next editor |
| `NG003` | `if-unsafe-directive` | error | `if` inside a `location` containing `try_files`, `proxy_pass`, `add_header` and friends: "if is evil", the block is an implicit location and inheritance is broken |
| `NG004` | `add-header-inheritance-drop` | warning | `add_header` in a location drops every parent `add_header` not repeated there, so security headers set at server level vanish on that route |
| `NG005` | `add-header-without-always` | info | Security `add_header` (HSTS, `X-Frame-Options`, CSP, ...) without `always`: missing from nginx-generated error and redirect responses |
| `NG006` | `alias-trailing-slash-mismatch` | error | `location /assets/` with `alias /var/www/assets;` (no trailing slash): the prefix is replaced textually, so files resolve to `assetsfile.txt` and 404 |
| `NG007` | `alias-path-traversal` | error | `location /static` with `alias /var/www/static/;`: the off-by-slash traversal, `/static../secret.txt` is served from outside the static root |
| `NG008` | `location-prefix-no-boundary` | info | Plain-prefix `location /api` with no trailing slash also matches `/apifoo` and `/api-v2` |
| `NG009` | `try-files-with-proxy-pass` | warning | `try_files` and `proxy_pass` in the same location: `try_files` checks disk first and its last parameter is an internal redirect, so `proxy_pass` is not the fallback. Use a named location |
| `NG010` | `try-files-php-fallback-drops-args` | warning | `try_files` fallback to `/index.php` with no `?$args`: the internal redirect drops the query string and `$_GET` arrives empty |
| `NG011` | `try-files-named-location-undefined` | warning | `try_files` falls back to a named location that does not exist in the server (in this file): fallback requests fail with a 500 |
| `NG012` | `proxy-pass-uri-replaces-prefix` | info | `proxy_pass http://backend/;` has a URI part, so the location prefix is stripped before forwarding (an error inside a regex location, where nginx rejects it outright) |
| `NG013` | `proxy-pass-variable-no-resolver` | error | `proxy_pass` with a variable and no `resolver` in scope: nginx resolves at request time and requests fail with "no resolver defined" |
| `NG014` | `proxy-host-header-missing` | warning | No `proxy_set_header Host` in scope: the backend sees the upstream name as `Host` and generates wrong redirects and absolute URLs |
| `NG015` | `proxy-forwarded-headers-missing` | info | No `X-Forwarded-For` or `X-Real-IP` set: the backend sees every visitor as nginx itself, breaking logs, rate limits and IP allowlists |
| `NG016` | `proxy-http-version-default` | info | `proxy_http_version` unset (HTTP/1.0 to the backend): no upstream keepalive, no chunked bodies, no websocket upgrades |
| `NG017` | `websocket-upgrade-headers-missing` | warning | Websocket-looking location (or an `Upgrade` header) missing `Upgrade`/`Connection` headers: the handshake reaches the backend as plain HTTP and fails |
| `NG018` | `proxy-next-upstream-non-idempotent` | warning | `proxy_next_upstream ... non_idempotent`: a POST already sent to one backend is retried on the next, so orders and payments can execute twice |
| `NG019` | `proxy-set-header-inheritance-drop` | warning | `proxy_set_header` in a location drops the parent level's headers (`Host`, `X-Forwarded-For`, ...) that are not repeated |
| `NG020` | `proxy-ssl-verify-off` | warning | `proxy_ssl_verify off` (warning) or unset, which defaults to off (info), for an https upstream: nginx encrypts to whatever answers, without checking it is the backend |
| `NG021` | `client-max-body-size-default` | info | Server proxies to a backend but never sets `client_max_body_size`: the 1m default rejects larger uploads with 413 before the backend sees them |
| `NG022` | `client-max-body-size-unlimited` | warning | `client_max_body_size 0` disables the body size check entirely: unbounded uploads fill the temp disk or tie up a worker |
| `NG023` | `ssl-protocols-weak` | error | `ssl_protocols` enables SSLv2/SSLv3/TLSv1/TLSv1.1: broken or deprecated versions a network attacker can negotiate a client down to |
| `NG024` | `ssl-ciphers-weak` | error | `ssl_ciphers` names RC4, DES/3DES, MD5, aNULL/eNULL, EXPORT or LOW suites (exclusions like `!aNULL` are fine) |
| `NG025` | `ssl-session-tickets-on` | warning | `ssl_session_tickets on`: tickets are encrypted with a long-lived key nginx does not rotate, so recorded sessions lose forward secrecy if it leaks |
| `NG026` | `ssl-stapling-missing` | info | TLS server without `ssl_stapling on`: clients must contact the CA themselves for revocation, or skip the check |
| `NG027` | `hsts-missing` | info | TLS server with no `Strict-Transport-Security` at server/http level: returning visitors can still be downgraded to plain HTTP |
| `NG028` | `listen-443-without-ssl` | error | `listen 443` without the `ssl` parameter: plain HTTP on the port everyone assumes is encrypted |
| `NG029` | `http-server-no-https-redirect` | info | Plain-HTTP server serving content while another server in the file serves HTTPS, with no redirect to https |
| `NG030` | `redirect-drops-query-string` | warning | Redirect built on `$uri` with no `$args`/`$request_uri`: the normalized path keeps no query string, so arguments are silently lost |
| `NG031` | `rewrite-no-flag-in-location` | warning | `rewrite` with no flag inside a location: a changed URI re-runs location matching, landing in a different location (or looping). Say `last` or `break` |
| `NG032` | `error-page-masks-status` | warning | `error_page 404 =200 ...` masks the error status: soft 404s get indexed and monitoring stays green while the page is gone |
| `NG033` | `server-tokens-on` | warning | `server_tokens on` (warning), or never turned off in an `http` block (info): error pages and the `Server` header advertise the exact nginx version |
| `NG034` | `autoindex-on` | warning | `autoindex on`: directories without an index file are served as browsable listings |
| `NG035` | `auth-basic-without-tls` | error | `auth_basic` on a server that does not serve TLS: credentials are base64, readable on the wire, replayed on every request |
| `NG036` | `allow-deny-unreachable` | warning | `allow`/`deny all;` before more specific rules: first match wins, so every rule after the catch-all is dead |
| `NG037` | `set-real-ip-from-world` | error | `set_real_ip_from 0.0.0.0/0` (or `::/0`): any client can spoof its address via the forwarded-for header, defeating IP allowlists and logs |
| `NG038` | `dav-methods-without-auth` | error | `dav_methods` write methods (PUT/DELETE/MKCOL/...) with no `auth_basic` and no allow/deny in scope: unauthenticated upload, overwrite and delete |
| `NG039` | `stub-status-public` | error | `stub_status` without an allow/deny fence: connection and request counters readable by anyone |
| `NG040` | `fastcgi-php-path-info` | error | PHP `location` passing to PHP-FPM with no `try_files $uri =404;` guard: `/uploads/avatar.jpg/evil.php` executes the upload as code under `cgi.fix_pathinfo` |
| `NG041` | `fastcgi-param-inheritance-drop` | warning | `fastcgi_param` in a location drops the parent level's parameters (or included `fastcgi_params`), `SCRIPT_FILENAME` included |
| `NG042` | `limit-zone-undefined` | warning | `limit_req`/`limit_conn` referencing a zone no `limit_req_zone`/`limit_conn_zone` defines in this file: nginx fails to start if it is not in an included file |
| `NG043` | `upstream-keepalive-missing` | info | `upstream` with no `keepalive`: a fresh TCP (and possibly TLS) connection to a backend for every request |
| `NG044` | `worker-processes-one` | info | `worker_processes 1`: one worker handles every connection while extra cores sit idle |
| `NG045` | `access-log-off` | warning | `access_log off`: requests leave no record to reconstruct an incident from |
| `NG046` | `error-log-debug` | warning | `error_log` at `debug` level: voluminous enough to slow the server and fill disks, and records request internals |
| `NG047` | `log-format-secrets` | error | `log_format` recording `$http_authorization`, `$http_cookie` or similar: working credentials and session cookies written to the access log |
| `NG048` | `default-server-missing` | info | Several servers on the same listen socket, none marked `default_server`: the first silently becomes the catch-all for unknown `Host` headers |
| `NG049` | `conflicting-server-name` | warning | Same `server_name` claimed by two servers on the same port: nginx warns "conflicting server name" and ignores the later one |
| `NG050` | `listen-http2-deprecated` | info | `listen ... http2` parameter, deprecated since nginx 1.25.1 in favour of `http2 on;` |
| `NG051` | `merge-slashes-off` | warning | `merge_slashes off`: `//admin` no longer matches `location /admin`, slipping past its auth and rate limits while backends normalize it back |
| `NG052` | `events-block-missing` | error | Main-config shape (main directives plus `http`) with no `events` block: nginx exits with "no events section in configuration" |
| `NG053` | `duplicate-singleton-directive` | error | Duplicated singleton directive in one block (two `root`, `proxy_pass`, `client_max_body_size`, ...): nginx rejects the config rather than letting the second win |

## Limitations

This is a shape-based, per-file scanner, not an nginx
parser, and it is honest about the seams:

- `include` files are not followed. A header set, a
  `limit_req_zone` defined, or a named location declared in
  an included snippet is invisible here, so a few findings
  (`NG011`, `NG042`, the inheritance checks) can be false
  positives on configs split across files. The messages say
  "in this file" where that matters. Scan the file that
  contains the relevant block, and treat cross-file
  safeguards as a reason to `--ignore` a rule for that
  path, not as a reason to stop scanning.
- Variables are not evaluated. A `proxy_pass` target, an
  `alias` path or a `server_name` built from variables is
  checked only where the shape is still decidable, and
  skipped where it is not.
- Third-party module directives are not known. The scanner
  never flags a directive just for being unfamiliar, because
  OpenResty, ModSecurity and friends add plenty; the cost
  is that a typo'd directive name is `nginx -t`'s job to
  catch, not this tool's.
- Inheritance is modeled for the blocks in the file
  (`http` → `server` → `location` → nested `location`/`if`),
  including the all-or-nothing families. It does not model
  which `location` a given request would actually match, so
  order-dependent surprises between regex locations are out
  of scope.
- Some findings are judgment calls at `info` severity: a
  plain-prefix `location /api` may be exactly what you
  meant, and `proxy_pass` with a URI part is often
  deliberate. Info findings never affect the exit code;
  they exist so the choice is made on purpose.
- It does not check certificates, file permissions, DNS,
  or whether the backend is up. `nginx -t`, a TLS scanner
  and your monitoring own those.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 -m nginx_traps examples/nginx.conf
```

Standard library only, Python 3.9+. MIT licensed.
