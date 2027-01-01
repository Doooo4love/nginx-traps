"""Scan nginx config files for traps that nothing complains about.

An nginx config that passes ``nginx -t`` can still be quietly
wrong in ways that only show up in production. ``add_header``
in a ``location`` drops every ``add_header`` inherited from
the ``server`` block, so the security headers you set once at
the top vanish on exactly the routes that set a header of
their own. ``location /static`` with ``alias
/var/www/static/;`` answers ``/static../secret.txt`` from
outside the static root, because the matched prefix is
replaced textually and ``static..`` is one path segment that
URI normalization never collapses. An ``if`` inside a
``location`` builds an implicit location of its own, so
``try_files`` or ``proxy_pass`` inside it behaves nothing
like the block it sits in. ``proxy_pass http://backend/;``
with a URI part strips the location prefix before forwarding
while ``proxy_pass http://backend;`` forwards the original
URI whole, and one trailing slash is the whole difference.
``auth_basic`` on a plain-HTTP server sends credentials
base64-encoded, which is to say in the clear. None of these
make the configuration invalid. Most make ``nginx -t`` print
"test is successful". Several only matter on the worst day.

nginx-traps reads a config file statement by statement,
tracking blocks and directives (comments are handled, braces
inside quoted strings and ``${variables}`` are not mistaken
for structure), and flags the shapes that produce those
bugs, explaining in plain English what nginx actually does
with the configuration and what to write instead: repeat the
security headers or move them, match the trailing slashes,
use ``try_files`` or a named location instead of ``if``, set
the ``Host`` header on purpose. Point it at files, a
directory, or stdin. Standard-library Python 3.9+, no
dependencies, and in particular no nginx binary and no
config parser library: the scanner is block-aware and
deliberately narrow, which the limitations in the README are
honest about.

It complements ``nginx -t``, gixy and nginxconfig.io; it
does not replace them. ``nginx -t`` is the authority on
whether a config loads at all, gixy does deeper security
analysis of a full config tree, and nginxconfig.io generates
a sane starting point. What this gives you is a zero-install
pass that runs anywhere Python runs, with no downloads and
no configuration, that puts the security traps and the
correctness traps in one list: the public ``stub_status``
and the weak TLS protocol next to the ``add_header``
inheritance drop, the redirect that loses the query string,
the conflicting ``server_name`` nginx silently ignores.
Detection is shape-based and per-file: ``include`` files are
not followed, so a safeguard defined in an included snippet
is not seen and a ``limit_req`` zone defined in another file
looks undefined here. A matched pair of trailing slashes, a
``try_files $uri =404;`` guard in front of PHP-FPM, and a
``stub_status`` location fenced in with ``allow``/``deny``
are left alone, because all of those are fine.
"""

import argparse
import json
import os
import re
import sys
from typing import NamedTuple

__version__ = "0.1.0"

SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}

# Stable rule codes. The slug is the human-readable name; the
# code never changes once shipped, so CI baselines can key
# on it.
RULES = {
    "NG001": "invalid-nginx-structure",
    "NG002": "if-in-location",
    "NG003": "if-unsafe-directive",
    "NG004": "add-header-inheritance-drop",
    "NG005": "add-header-without-always",
    "NG006": "alias-trailing-slash-mismatch",
    "NG007": "alias-path-traversal",
    "NG008": "location-prefix-no-boundary",
    "NG009": "try-files-with-proxy-pass",
    "NG010": "try-files-php-fallback-drops-args",
    "NG011": "try-files-named-location-undefined",
    "NG012": "proxy-pass-uri-replaces-prefix",
    "NG013": "proxy-pass-variable-no-resolver",
    "NG014": "proxy-host-header-missing",
    "NG015": "proxy-forwarded-headers-missing",
    "NG016": "proxy-http-version-default",
    "NG017": "websocket-upgrade-headers-missing",
    "NG018": "proxy-next-upstream-non-idempotent",
    "NG019": "proxy-set-header-inheritance-drop",
    "NG020": "proxy-ssl-verify-off",
    "NG021": "client-max-body-size-default",
    "NG022": "client-max-body-size-unlimited",
    "NG023": "ssl-protocols-weak",
    "NG024": "ssl-ciphers-weak",
    "NG025": "ssl-session-tickets-on",
    "NG026": "ssl-stapling-missing",
    "NG027": "hsts-missing",
    "NG028": "listen-443-without-ssl",
    "NG029": "http-server-no-https-redirect",
    "NG030": "redirect-drops-query-string",
    "NG031": "rewrite-no-flag-in-location",
    "NG032": "error-page-masks-status",
    "NG033": "server-tokens-on",
    "NG034": "autoindex-on",
    "NG035": "auth-basic-without-tls",
    "NG036": "allow-deny-unreachable",
    "NG037": "set-real-ip-from-world",
    "NG038": "dav-methods-without-auth",
    "NG039": "stub-status-public",
    "NG040": "fastcgi-php-path-info",
    "NG041": "fastcgi-param-inheritance-drop",
    "NG042": "limit-zone-undefined",
    "NG043": "upstream-keepalive-missing",
    "NG044": "worker-processes-one",
    "NG045": "access-log-off",
    "NG046": "error-log-debug",
    "NG047": "log-format-secrets",
    "NG048": "default-server-missing",
    "NG049": "conflicting-server-name",
    "NG050": "listen-http2-deprecated",
    "NG051": "merge-slashes-off",
    "NG052": "events-block-missing",
    "NG053": "duplicate-singleton-directive",
}

SEVERITIES = {
    "NG001": "error", "NG002": "warning", "NG003": "error",
    "NG004": "warning", "NG005": "info", "NG006": "error",
    "NG007": "error", "NG008": "info", "NG009": "warning",
    "NG010": "warning", "NG011": "warning", "NG012": "info",
    "NG013": "error", "NG014": "warning", "NG015": "info",
    "NG016": "info", "NG017": "warning", "NG018": "warning",
    "NG019": "warning", "NG020": "warning", "NG021": "info",
    "NG022": "warning", "NG023": "error", "NG024": "error",
    "NG025": "warning", "NG026": "info", "NG027": "info",
    "NG028": "error", "NG029": "info", "NG030": "warning",
    "NG031": "warning", "NG032": "warning", "NG033": "warning",
    "NG034": "warning", "NG035": "error", "NG036": "warning",
    "NG037": "error", "NG038": "error", "NG039": "error",
    "NG040": "error", "NG041": "warning", "NG042": "warning",
    "NG043": "info", "NG044": "info", "NG045": "warning",
    "NG046": "warning", "NG047": "error", "NG048": "info",
    "NG049": "warning", "NG050": "info", "NG051": "warning",
    "NG052": "error", "NG053": "error",
}

SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", ".tox",
             "node_modules", ".eggs", "dist", "build"}

# add_header values that only matter on the responses nginx
# generates itself (errors, redirects), where a missing
# "always" parameter silently drops them.
SECURITY_HEADERS = {
    "strict-transport-security", "x-frame-options",
    "x-content-type-options", "content-security-policy",
    "referrer-policy", "permissions-policy",
    "x-xss-protection", "cross-origin-opener-policy",
    "cross-origin-resource-policy",
}

# Directives nginx rejects when repeated in the same block
# ("directive is duplicate"). Deliberately short: directives
# that may legitimately repeat (listen, server_name, index,
# ssl_certificate for dual RSA/ECDSA certs) are not here.
SINGLETONS = {
    "root", "alias", "proxy_pass", "fastcgi_pass",
    "client_max_body_size", "worker_processes",
}

WEAK_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}
WEAK_CIPHER_MARKERS = ("rc4", "rc2", "md5", "anull", "enull",
                       "export", "low", "adh", "aecdh", "des")
DAV_WRITE_METHODS = {"put", "delete", "mkcol", "copy", "move"}
WS_PATH_SEGMENTS = {"ws", "wss", "websocket", "websockets",
                    "socket.io"}
# Prefix locations that are conventionally exact endpoints;
# flagging the missing boundary there would be noise.
BOUNDARY_EXEMPT = {"/health", "/healthz", "/ping", "/status",
                   "/ready", "/live", "/metrics"}
LOG_SECRET_VARS = (
    "$http_authorization", "$http_proxy_authorization",
    "$http_cookie", "$cookie_", "$http_x_api_key",
    "$arg_password", "$arg_token", "$arg_api_key",
    "$arg_secret",
)


class Finding(NamedTuple):
    file: str
    line: int
    col: int
    severity: str  # "error", "warning" or "info"
    code: str       # stable code, e.g. "NG004"
    rule: str       # slug, e.g. "add-header-inheritance-drop"
    message: str

    def __str__(self):
        return "%s:%d:%d: %s %s %s: %s" % (
            self.file, self.line, self.col, self.severity,
            self.code, self.rule, self.message)

    def as_dict(self):
        return {"file": self.file, "line": self.line,
                "col": self.col, "severity": self.severity,
                "code": self.code, "rule": self.rule,
                "message": self.message}


class Directive(NamedTuple):
    name: str
    args: tuple     # argument tokens, quotes stripped
    line: int       # 1-based
    col: int
    block: object   # containing Block


class Block(object):
    """One nginx block: kind, args, direct directives, children."""

    def __init__(self, kind, args, line, col, parent):
        self.kind = kind
        self.args = args
        self.line = line
        self.col = col
        self.parent = parent
        self.directives = []   # every Directive, in order
        self.children = []     # nested Blocks, in order

    def describe(self):
        if self.kind == "location" and self.args:
            return "location %s" % " ".join(self.args)
        if self.kind == "server":
            names = self.directive_args("server_name")
            if names:
                return "server %s" % names[0]
            return "server block"
        if self.kind == "upstream" and self.args:
            return "upstream %s" % self.args[0]
        if self.kind == "if":
            return "if block"
        return "%s block" % self.kind

    def dirs(self, name):
        return [d for d in self.directives if d.name == name]

    def has(self, name):
        return any(d.name == name for d in self.directives)

    def first(self, name):
        for d in self.directives:
            if d.name == name:
                return d
        return None

    def directive_args(self, name):
        found = self.first(name)
        return found.args if found else ()

    def ancestors(self):
        """Containing blocks, nearest first, root last."""
        chain = []
        node = self.parent
        while node is not None:
            chain.append(node)
            node = node.parent
        return chain

    def chain(self):
        """This block plus its ancestors, nearest first."""
        return [self] + self.ancestors()

    def walk(self):
        yield self
        for child in self.children:
            for node in child.walk():
                yield node

    def nearest_with(self, name):
        """Nearest block in the chain holding directive *name*.

        This is how nginx inheritance works for the
        all-or-nothing directive families (add_header,
        proxy_set_header, fastcgi_param) and, per-directive,
        for scalar settings: the nearest level that sets
        anything wins outright.
        """
        for node in self.chain():
            if node.has(name):
                return node
        return None

    def inherited(self, name):
        """Nearest directive *name* in scope, or None."""
        node = self.nearest_with(name)
        return node.first(name) if node else None


def _tokenize_args(text):
    """Split a statement into tokens, honoring quotes.

    Quoted strings keep their contents (quotes stripped) as a
    single token; ``${variable}`` stays inside its token.
    """
    tokens = []
    current = []
    quote = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\" and i + 1 < len(text):
                current.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            else:
                current.append(ch)
            i += 1
        elif ch in "\"'":
            quote = ch
            i += 1
        elif ch.isspace():
            if current:
                tokens.append("".join(current))
                current = []
            i += 1
        else:
            current.append(ch)
            i += 1
    if current:
        tokens.append("".join(current))
    return tokens


def _parse(text):
    """Parse config text into (root Block, structure errors).

    Statements end at ``;`` (directive), ``{`` (block header)
    or ``}`` (block close). Comments run from ``#`` to end of
    line outside quotes. Braces inside quoted strings,
    ``${variables}`` and regex quantifiers like ``\\d{2,3}``
    are not structure. A statement that runs into ``}`` or
    end of file without its ``;`` is recorded as a structure
    error, the way nginx reports "directive is not terminated
    by ;".
    """
    root = Block("", (), 1, 1, None)
    errors = []  # (line, col, message)
    stack = [root]
    buf = []
    buf_line = buf_col = None
    line = 1
    col = 1
    i = 0
    n = len(text)

    def flush_directive():
        nonlocal buf, buf_line, buf_col
        tokens = _tokenize_args("".join(buf))
        buf = []
        if not tokens:
            buf_line = buf_col = None
            return None
        directive = Directive(tokens[0], tuple(tokens[1:]),
                              buf_line or line, buf_col or col,
                              stack[-1])
        stack[-1].directives.append(directive)
        buf_line = buf_col = None
        return directive

    def pending_text():
        return "".join(buf).strip()

    while i < n:
        ch = text[i]
        if ch == "\n":
            if buf:
                buf.append(ch)
            line += 1
            col = 1
            i += 1
            continue
        if ch == "#" and not _in_quote(buf):
            # Comment to end of line. A '#' glued to a token
            # (a URL fragment in a rewrite, say) is part of
            # the token in nginx only when quoted, so an
            # unquoted '#' after whitespace or at statement
            # start begins a comment.
            prev = buf[-1][-1] if buf and buf[-1] else ""
            if not pending_text() or prev.isspace():
                while i < n and text[i] != "\n":
                    i += 1
                    col += 1
                continue
        if ch in "\"'":
            # Copy the quoted string verbatim into the buffer
            # so braces/semicolons inside it stay inert.
            if buf_line is None:
                buf_line, buf_col = line, col
            quote = ch
            buf.append(ch)
            i += 1
            col += 1
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    buf.append(text[i:i + 2])
                    if text[i + 1] == "\n":
                        line += 1
                        col = 1
                    else:
                        col += 2
                    i += 2
                    continue
                if text[i] == "\n":
                    line += 1
                    col = 1
                else:
                    col += 1
                buf.append(text[i])
                i += 1
            if i < n:
                buf.append(text[i])
                i += 1
                col += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "{":
            if buf_line is None:
                buf_line, buf_col = line, col
            end = text.find("}", i + 2)
            if end == -1:
                end = n - 1
            segment = text[i:end + 1]
            buf.append(segment)
            col += len(segment)
            i = end + 1
            continue
        if ch == "{" and _is_quantifier(text, i):
            if buf_line is None:
                buf_line, buf_col = line, col
            end = text.find("}", i)
            segment = text[i:end + 1]
            buf.append(segment)
            col += len(segment)
            i = end + 1
            continue
        if ch == ";":
            if pending_text():
                flush_directive()
            else:
                buf = []
                buf_line = buf_col = None
            i += 1
            col += 1
            continue
        if ch == "{":
            tokens = _tokenize_args("".join(buf))
            start_line = buf_line or line
            start_col = buf_col or col
            buf = []
            buf_line = buf_col = None
            if not tokens:
                errors.append((line, col,
                               "'{' with no block name before it"))
                block = Block("", (), line, col, stack[-1])
            else:
                block = Block(tokens[0], tuple(tokens[1:]),
                              start_line, start_col, stack[-1])
            stack[-1].children.append(block)
            stack.append(block)
            i += 1
            col += 1
            continue
        if ch == "}":
            if pending_text():
                tokens = _tokenize_args("".join(buf))
                errors.append((
                    buf_line or line, buf_col or col,
                    "directive \"%s\" is not terminated by \";\" "
                    "before the closing brace" % tokens[0]))
                flush_directive()
            else:
                buf = []
                buf_line = buf_col = None
            if len(stack) == 1:
                errors.append((line, col,
                               "unmatched '}' with no open block"))
            else:
                stack.pop()
            i += 1
            col += 1
            continue
        if not ch.isspace() and buf_line is None:
            buf_line, buf_col = line, col
        buf.append(ch)
        i += 1
        col += 1

    if pending_text():
        tokens = _tokenize_args("".join(buf))
        errors.append((
            buf_line or line, buf_col or col,
            "directive \"%s\" is not terminated by \";\" before "
            "end of file" % tokens[0]))
        flush_directive()
    for block in stack[1:]:
        errors.append((
            block.line, block.col,
            "%s block opened here is never closed; a missing "
            "'}' makes nginx reject the whole config"
            % (block.kind or "unnamed")))
    return root, errors


def _in_quote(buf):
    """True if the buffered statement has an open quote."""
    quote = None
    for chunk in buf:
        for ch in chunk:
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "\"'":
                quote = ch
    return quote is not None


def _is_quantifier(text, i):
    """True if the '{' at *i* is a regex quantifier {2,3}."""
    match = re.match(r"\{\d+(,\d*)?\}", text[i:])
    return bool(match)


def _location_path(block):
    """(modifier, path) for a location block, else (None, None)."""
    if block.kind != "location" or not block.args:
        return None, None
    if block.args[0] in ("=", "~", "~*", "^~") \
            and len(block.args) > 1:
        return block.args[0], block.args[1]
    return "", block.args[0]


def _listen_parts(directive):
    """(address, port, params) for a listen directive."""
    if not directive.args:
        return None, None, ()
    target = directive.args[0]
    params = directive.args[1:]
    if target.startswith("unix:"):
        return target, None, params
    if target.startswith("["):
        match = re.match(r"(\[[^\]]*\])(?::(\d+))?$", target)
        if match:
            return match.group(1), match.group(2), params
        return target, None, params
    if ":" in target:
        addr, _, port = target.rpartition(":")
        return addr, port, params
    if target.isdigit():
        return "*", target, params
    return target, None, params


def _is_ssl_server(server):
    for directive in server.dirs("listen"):
        _, _, params = _listen_parts(directive)
        if "ssl" in params:
            return True
    ssl = server.first("ssl")
    return bool(ssl and ssl.args and ssl.args[0] == "on")


def _server_of(block):
    for node in block.chain():
        if node.kind == "server":
            return node
    return None


def _header_names(block, directive_name):
    names = []
    for directive in block.dirs(directive_name):
        if directive.args:
            names.append(directive.args[0])
    return names


class _Scanner(object):
    def __init__(self, text, filename):
        self.filename = filename
        self.findings = []
        self.root, self.structure_errors = _parse(text)
        self.blocks = list(self.root.walk())
        self.servers = [b for b in self.blocks
                        if b.kind == "server"]
        self.locations = [b for b in self.blocks
                          if b.kind == "location"]

    def add(self, line, col, code, message, severity=None):
        self.findings.append(Finding(
            self.filename, line, col,
            severity or SEVERITIES[code], code, RULES[code],
            message))

    def add_dir(self, directive, code, message, severity=None):
        self.add(directive.line, directive.col, code, message,
                 severity=severity)

    def add_block(self, block, code, message, severity=None):
        self.add(block.line, block.col, code, message,
                 severity=severity)

    def run(self):
        self._check_structure()
        self._check_if_blocks()
        self._check_header_inheritance()
        self._check_alias_and_locations()
        self._check_try_files()
        self._check_proxy()
        self._check_body_size()
        self._check_tls()
        self._check_redirects_and_rewrites()
        self._check_misc_directives()
        self._check_access_control()
        self._check_fastcgi()
        self._check_zones_and_upstreams()
        self._check_logging()
        self._check_servers()
        self.findings.sort(key=lambda f: (
            f.line, f.col, SEVERITY_RANK[f.severity], f.code))
        return self.findings

    # NG001, NG052, NG053
    def _check_structure(self):
        for line, col, message in self.structure_errors:
            self.add(line, col, "NG001",
                     "%s: nginx refuses to load a config with "
                     "broken structure, so nothing in this file "
                     "is serving traffic until it is fixed. "
                     "Run nginx -t to see the same complaint "
                     "from nginx itself" % message)
        top = self.root.children
        http_blocks = [b for b in top if b.kind == "http"]
        if http_blocks and not any(b.kind == "events"
                                   for b in top):
            main_directives = {"user", "pid", "worker_processes",
                               "error_log", "daemon"}
            if any(d.name in main_directives
                   for d in self.root.directives):
                self.add_block(
                    http_blocks[0], "NG052",
                    "this looks like a main nginx.conf (main-"
                    "context directives plus an http block) but "
                    "there is no events block: nginx exits at "
                    "startup with \"no events section in "
                    "configuration\". Add events { "
                    "worker_connections 1024; } at the top "
                    "level")
        for block in self.blocks:
            seen = {}
            for directive in block.directives:
                if directive.name not in SINGLETONS:
                    continue
                if directive.name in seen:
                    self.add_dir(
                        directive, "NG053",
                        "duplicate %s directive in %s (first "
                        "one on line %d): nginx rejects the "
                        "config with \"%s directive is "
                        "duplicate\" rather than letting the "
                        "second value win. Delete one of them"
                        % (directive.name, block.describe()
                           if block.kind else "the top level",
                           seen[directive.name].line,
                           directive.name))
                else:
                    seen[directive.name] = directive

    # NG002, NG003
    def _check_if_blocks(self):
        for block in self.blocks:
            if block.kind != "if" or block.parent is None \
                    or block.parent.kind != "location":
                continue
            unsafe = []
            for directive in block.directives:
                if directive.name == "return":
                    continue
                if directive.name == "rewrite" \
                        and directive.args \
                        and directive.args[-1] == "last":
                    continue
                unsafe.append(directive)
            for child in block.children:
                unsafe.append(child)
            if unsafe:
                names = ", ".join(sorted({
                    getattr(u, "name", None) or u.kind
                    for u in unsafe}))
                self.add_block(
                    block, "NG003",
                    "if inside %s containing %s: \"if is evil\" "
                    "because the if builds an implicit location "
                    "of its own, so directives like try_files, "
                    "proxy_pass and add_header inside it do not "
                    "run in the location you wrote them in and "
                    "inheritance from that location is broken. "
                    "Only return and rewrite ... last are "
                    "reliably safe inside if. Restructure with "
                    "try_files, a named location, or a map "
                    "instead" % (block.parent.describe(), names))
            else:
                self.add_block(
                    block, "NG002",
                    "if inside %s: even with only return / "
                    "rewrite ... last inside, which are the "
                    "reliably safe patterns, the if creates an "
                    "implicit location and surprises people "
                    "when the block grows. It works today; "
                    "keep it to return/rewrite-last forever, "
                    "or replace it with try_files or a map "
                    "before someone adds a directive to it"
                    % block.parent.describe())

    # NG004, NG005, NG019, NG041
    def _check_header_inheritance(self):
        for block in self.blocks:
            if block.kind not in ("location", "server", "if"):
                continue
            self._inheritance_drop(block, "add_header", "NG004",
                                   "security headers set at the "
                                   "parent level")
            self._inheritance_drop(block, "proxy_set_header",
                                   "NG019",
                                   "headers set at the parent "
                                   "level")
        for block in self.blocks:
            for directive in block.dirs("add_header"):
                if len(directive.args) < 2:
                    continue
                header = directive.args[0]
                if header.lower() not in SECURITY_HEADERS:
                    continue
                if directive.args[-1].lower() == "always":
                    continue
                self.add_dir(
                    directive, "NG005",
                    "add_header %s without \"always\" in %s: "
                    "nginx only adds the header to responses "
                    "with status 200, 201, 204, 206, 301, 302, "
                    "303, 304, 307 or 308, so error responses "
                    "generated by nginx itself (404, 413, 502) "
                    "go out without it, which is exactly when "
                    "a scanner or a browser checks. Append "
                    "\"always\" if the header should be on "
                    "every response"
                    % (header, block.describe()
                       if block.kind else "the top level"))

    def _inheritance_drop(self, block, name, code, what):
        own = block.dirs(name)
        if not own:
            return
        parent = None
        for node in block.ancestors():
            if node.has(name):
                parent = node
                break
        if parent is None:
            return
        own_names = {d.args[0].lower() for d in own if d.args}
        dropped = [n for n in _header_names(parent, name)
                   if n.lower() not in own_names]
        if not dropped:
            return
        self.add_dir(
            own[0], code,
            "%s in %s drops the %s inherited from %s: %s "
            "inheritance is all-or-nothing, so defining any "
            "%s here discards every parent one that is not "
            "repeated. Repeat %s here, or move the shared "
            "headers into an included snippet used at both "
            "levels"
            % (name, block.describe(), what, parent.describe(),
               name, name,
               ", ".join(dropped)))

    # NG006, NG007, NG008, NG034
    def _check_alias_and_locations(self):
        for block in self.locations:
            modifier, path = _location_path(block)
            alias = block.first("alias")
            if alias and alias.args and modifier in ("", "^~") \
                    and path and "$" not in alias.args[0]:
                target = alias.args[0]
                if path.endswith("/") \
                        and not target.endswith("/"):
                    self.add_dir(
                        alias, "NG006",
                        "location %s ends with a slash but "
                        "alias %s does not: nginx replaces the "
                        "matched prefix textually, so a request "
                        "for %sfile.txt is read from %sfile.txt "
                        "with no separator, and every file 404s "
                        "(or a sibling file is served). Make "
                        "both end with a slash, or neither"
                        % (path, target, path, target))
                elif not path.endswith("/") and path != "/" \
                        and target.endswith("/"):
                    self.add_dir(
                        alias, "NG007",
                        "location %s has no trailing slash but "
                        "alias %s does: this is the off-by-slash "
                        "path traversal. A request for "
                        "%s../secret.txt matches the prefix, "
                        "the remainder ../secret.txt is appended "
                        "to the alias, and nginx serves a file "
                        "outside %s. Add the trailing slash to "
                        "the location (location %s/) so the "
                        "prefix can only match whole path "
                        "segments" % (path, target, path, target,
                                      path))
            if modifier in ("", "^~") and path \
                    and len(path) > 1 \
                    and not path.endswith("/") \
                    and path not in BOUNDARY_EXEMPT \
                    and "." not in path.rsplit("/", 1)[-1] \
                    and not alias:
                self.add_block(
                    block, "NG008",
                    "location %s is a plain prefix match with "
                    "no trailing slash, so it also matches "
                    "%sfoo and %s-v2, not just %s and paths "
                    "under it. If that is not intended, use "
                    "location %s/ plus an exact location = %s "
                    "for the bare path"
                    % (path, path, path, path, path, path))
        for block in self.blocks:
            for directive in block.dirs("autoindex"):
                if directive.args and directive.args[0] == "on":
                    self.add_dir(
                        directive, "NG034",
                        "autoindex on in %s: any directory "
                        "without an index file is served as a "
                        "browsable listing, exposing file names "
                        "(backups, .env copies, exports) to "
                        "anyone who guesses the path. Turn it "
                        "off unless public listings are the "
                        "point of this location"
                        % (block.describe() if block.kind
                           else "the top level"))

    # NG009, NG010, NG011
    def _check_try_files(self):
        for block in self.blocks:
            for directive in block.dirs("try_files"):
                if block.has("proxy_pass"):
                    self.add_dir(
                        directive, "NG009",
                        "try_files and proxy_pass in the same "
                        "%s: try_files checks the local disk "
                        "first and its last parameter is an "
                        "internal redirect, so proxy_pass is not "
                        "used as the fallback when no file "
                        "exists, and a stray local file shadows "
                        "the backend. Move proxy_pass into a "
                        "named location (location @backend) and "
                        "make it the last try_files parameter"
                        % block.describe())
                if not directive.args:
                    continue
                last = directive.args[-1]
                if re.search(r"\.php($|\?)", last) \
                        and "?" not in last:
                    self.add_dir(
                        directive, "NG010",
                        "try_files fallback %s has no query "
                        "string: the internal redirect to the "
                        "PHP front controller drops the original "
                        "arguments, so $_GET arrives empty even "
                        "though the URL in the browser has a "
                        "query. Write %s?$args (or "
                        "$is_args$args) as the fallback"
                        % (last, last))
                if last.startswith("@"):
                    server = _server_of(block)
                    scope = server if server else self.root
                    defined = any(
                        _location_path(loc)[1] == last
                        for loc in scope.walk()
                        if loc.kind == "location")
                    if not defined:
                        self.add_dir(
                            directive, "NG011",
                            "try_files falls back to named "
                            "location %s, but no location %s "
                            "exists in %s in this file: requests "
                            "that reach the fallback fail with a "
                            "500 (\"named location not found\") "
                            "instead of being served. Define the "
                            "named location, or check the spelling"
                            % (last, last,
                               "this server" if server
                               else "this file"))

    # NG012-NG020
    def _check_proxy(self):
        for block in self.blocks:
            for directive in block.dirs("proxy_pass"):
                self._check_one_proxy(block, directive)
            for directive in block.dirs("proxy_next_upstream"):
                if "non_idempotent" in directive.args:
                    self.add_dir(
                        directive, "NG018",
                        "proxy_next_upstream includes "
                        "non_idempotent in %s: nginx will retry "
                        "a POST (or other non-idempotent "
                        "request) on the next upstream even "
                        "after it was already sent to the first "
                        "one, so a payment or order can be "
                        "executed twice when the first backend "
                        "processed it and then failed to answer. "
                        "Only keep this if the backend "
                        "deduplicates retries"
                        % block.describe())

    def _check_one_proxy(self, block, directive):
        if not directive.args:
            return
        target = directive.args[0]
        modifier, path = _location_path(block)
        match = re.match(r"(https?)://([^/]+)(/.*)?$", target)
        if "$" in target:
            if block.inherited("resolver") is None:
                self.add_dir(
                    directive, "NG013",
                    "proxy_pass %s uses a variable, so nginx "
                    "resolves the upstream name at request time "
                    "instead of at startup, and there is no "
                    "resolver directive in scope in this file: "
                    "requests fail with \"no resolver defined "
                    "to resolve\" and a 502. Add resolver "
                    "1.1.1.1 (or your DNS) at http, server or "
                    "location level" % target)
        elif match and match.group(3):
            uri = match.group(3)
            if modifier in ("~", "~*"):
                self.add_dir(
                    directive, "NG012",
                    "proxy_pass %s has a URI part (%s) inside "
                    "regex %s: nginx rejects this outright "
                    "(\"proxy_pass cannot have URI part in "
                    "location given by regular expression\"), "
                    "so the config does not load. Drop the URI "
                    "part and rewrite the path first if it "
                    "needs changing" % (target, uri,
                                        block.describe()),
                    severity="error")
            elif modifier in ("", "^~") and path \
                    and path != "/":
                self.add_dir(
                    directive, "NG012",
                    "proxy_pass %s has a URI part (%s), so the "
                    "matched location prefix %s is replaced by "
                    "%s before forwarding: a request for %sfoo "
                    "reaches the backend as %sfoo, not %sfoo. "
                    "That is right if the backend expects "
                    "paths without the prefix, and a silent "
                    "404 factory if it expects the full path; "
                    "drop the URI part (proxy_pass %s://%s;) "
                    "to forward the original URI unchanged"
                    % (target, uri, path, uri, path,
                       uri if uri.endswith("/") else uri + "/",
                       path, match.group(1), match.group(2)))

        header_block = block.nearest_with("proxy_set_header")
        headers = {}
        if header_block is not None:
            for directive in header_block.dirs(
                    "proxy_set_header"):
                if directive.args:
                    headers[directive.args[0].lower()] = (
                        directive.args[1]
                        if len(directive.args) > 1 else "")
        if "host" not in headers:
            self.add_dir(
                directive, "NG014",
                "no proxy_set_header Host in scope for %s: "
                "nginx sends Host: %s (the upstream name) by "
                "default, so the backend sees a Host that "
                "matches no virtual host it knows and "
                "generates redirects and absolute URLs for "
                "the wrong name. Add proxy_set_header Host "
                "$host; unless the backend really routes on "
                "the upstream name"
                % (block.describe(),
                   match.group(2) if match else "$proxy_host"))
        if "x-forwarded-for" not in headers \
                and "x-real-ip" not in headers:
            self.add_dir(
                directive, "NG015",
                "no X-Forwarded-For or X-Real-IP header set "
                "for %s: the backend only sees nginx's "
                "address as the client, so its logs, rate "
                "limits and IP allowlists all treat every "
                "visitor as one client. Add proxy_set_header "
                "X-Forwarded-For $proxy_add_x_forwarded_for; "
                "and X-Real-IP $remote_addr;" % block.describe())
        version = block.inherited("proxy_http_version")
        if version is None or not version.args \
                or version.args[0] != "1.1":
            self.add_dir(
                directive, "NG016",
                "proxy_http_version is %s for %s: nginx "
                "speaks HTTP/1.0 to the backend by default, "
                "which disables upstream keepalive and "
                "chunked request bodies and breaks websocket "
                "upgrades. Set proxy_http_version 1.1; (with "
                "proxy_set_header Connection \"\"; for "
                "keepalive, or the Upgrade headers for "
                "websockets)"
                % ("not set" if version is None
                   else version.args[0], block.describe()))
        self._check_websocket(block, directive, headers, path)
        if match and match.group(1) == "https":
            verify = block.inherited("proxy_ssl_verify")
            if verify is None:
                self.add_dir(
                    directive, "NG020",
                    "proxy_pass to an https upstream in %s "
                    "with no proxy_ssl_verify: verification "
                    "defaults to off, so nginx accepts any "
                    "certificate the upstream (or anything "
                    "that can impersonate it on the network) "
                    "presents. Set proxy_ssl_verify on; with "
                    "proxy_ssl_trusted_certificate pointing at "
                    "the CA that issued the backend's "
                    "certificate" % block.describe(),
                    severity="info")
            elif verify.args and verify.args[0] == "off":
                self.add_dir(
                    directive, "NG020",
                    "proxy_ssl_verify off for the https "
                    "upstream in %s: nginx encrypts to "
                    "whatever answers, without checking it is "
                    "really the backend, so the TLS hop "
                    "protects against eavesdropping but not "
                    "impersonation. Turn verification on and "
                    "give proxy_ssl_trusted_certificate the "
                    "issuing CA" % block.describe())

    def _check_websocket(self, block, directive, headers, path):
        has_upgrade = "upgrade" in headers
        # Connection "" is the keepalive idiom, not a
        # websocket header; only an upgrade value (or a
        # variable like $connection_upgrade) counts.
        connection_value = headers.get("connection", "")
        has_connection = "upgrade" in connection_value.lower() \
            or "$" in connection_value
        path_hint = False
        if path:
            segments = [s for s in path.split("/") if s]
            path_hint = any(s.lower() in WS_PATH_SEGMENTS
                            for s in segments)
        if has_upgrade and has_connection:
            return
        if not (path_hint or has_upgrade or has_connection):
            return
        missing = []
        if not has_upgrade:
            missing.append("proxy_set_header Upgrade "
                           "$http_upgrade;")
        if not has_connection:
            missing.append("proxy_set_header Connection "
                           "\"upgrade\";")
        self.add_dir(
            directive, "NG017",
            "%s looks like a websocket endpoint but a "
            "header %s missing: without both Upgrade and Connection "
            "headers (and proxy_http_version 1.1) the "
            "handshake reaches the backend as a plain HTTP "
            "request and the upgrade fails, usually as a "
            "400 or a connection that closes immediately. "
            "Add %s"
            % (block.describe(),
               "is" if len(missing) == 1 else "are",
               " and ".join(missing)))

    # NG021, NG022
    def _check_body_size(self):
        for block in self.blocks:
            for directive in block.dirs("client_max_body_size"):
                if directive.args and directive.args[0] == "0":
                    self.add_dir(
                        directive, "NG022",
                        "client_max_body_size 0 in %s disables "
                        "the request body size check entirely: "
                        "a client can upload an unbounded body, "
                        "filling the client_body_temp disk or "
                        "tying up a worker for as long as it "
                        "keeps sending. Set a finite limit a "
                        "little above the largest legitimate "
                        "upload" % block.describe())
        for server in self.servers:
            has_backend = any(
                node.has("proxy_pass") or node.has("fastcgi_pass")
                for node in server.walk())
            if not has_backend:
                continue
            if server.inherited("client_max_body_size") \
                    is not None:
                continue
            if any(node.has("client_max_body_size")
                   for node in server.walk()):
                continue
            self.add_block(
                server, "NG021",
                "%s proxies to a backend but never sets "
                "client_max_body_size, so the 1m default "
                "applies: uploads and request bodies over "
                "1 MB are rejected with 413 Request Entity "
                "Too Large before the backend sees them, "
                "which looks like an application bug. Set "
                "client_max_body_size to the largest "
                "legitimate body (for example 20m) at server "
                "or location level" % server.describe())

    # NG023-NG029, NG033 (partly), NG050
    def _check_tls(self):
        for block in self.blocks:
            for directive in block.dirs("ssl_protocols"):
                weak = [a for a in directive.args
                        if a.lower() in WEAK_PROTOCOLS]
                if weak:
                    self.add_dir(
                        directive, "NG023",
                        "ssl_protocols enables %s in %s: these "
                        "protocol versions are broken or "
                        "deprecated (SSLv3 fell to POODLE, "
                        "TLSv1.0/1.1 are refused by modern "
                        "browsers and fail PCI DSS), and "
                        "offering them lets a network attacker "
                        "negotiate a client down. Restrict to "
                        "TLSv1.2 TLSv1.3"
                        % (" ".join(weak), block.describe()))
            for directive in block.dirs("ssl_ciphers"):
                weak = []
                for token in ":".join(directive.args).split(":"):
                    token = token.strip()
                    if not token or token[0] in "!-":
                        continue
                    lowered = token.lower()
                    if lowered.startswith("exp") or any(
                            marker in lowered
                            for marker in WEAK_CIPHER_MARKERS):
                        weak.append(token)
                if weak:
                    self.add_dir(
                        directive, "NG024",
                        "ssl_ciphers in %s includes %s: these "
                        "are anonymous, export-grade or broken "
                        "ciphers (RC4, DES/3DES, MD5, aNULL/"
                        "eNULL) that either do not authenticate "
                        "the server or can be decrypted with "
                        "modest effort, and scanners flag them "
                        "on sight. Use a current cipher list "
                        "(Mozilla's intermediate profile) and "
                        "exclude with !aNULL:!MD5 style terms "
                        "rather than naming weak suites"
                        % (block.describe(), ", ".join(weak)))
            for directive in block.dirs("ssl_session_tickets"):
                if directive.args and directive.args[0] == "on":
                    self.add_dir(
                        directive, "NG025",
                        "ssl_session_tickets on in %s: session "
                        "tickets are encrypted with a long-lived "
                        "key nginx does not rotate by itself, so "
                        "whoever later obtains that key can "
                        "decrypt recorded sessions and forward "
                        "secrecy is lost. Turn tickets off "
                        "(ssl_session_tickets off;) and rely on "
                        "the session cache, unless you rotate "
                        "ticket keys yourself"
                        % block.describe())
            for directive in block.dirs("server_tokens"):
                if directive.args and directive.args[0] == "on":
                    self.add_dir(
                        directive, "NG033",
                        "server_tokens on in %s: error pages "
                        "and the Server header advertise the "
                        "exact nginx version, handing scanners a "
                        "shopping list of which CVEs to try. Set "
                        "server_tokens off; (it does not hide "
                        "that the server is nginx, and does not "
                        "need to)"
                        % (block.describe() if block.kind
                           else "the top level"))
            for directive in block.dirs("listen"):
                addr, port, params = _listen_parts(directive)
                if "http2" in params:
                    self.add_dir(
                        directive, "NG050",
                        "listen ... http2 in %s is the "
                        "deprecated spelling: since nginx "
                        "1.25.1 the parameter is deprecated in "
                        "favour of a separate http2 on; "
                        "directive, and current versions warn "
                        "about it at startup. Move to http2 on; "
                        "when every server here runs 1.25.1+"
                        % block.describe())
                if port == "443" and "ssl" not in params \
                        and not _is_ssl_server(block):
                    self.add_dir(
                        directive, "NG028",
                        "listen %s in %s has no ssl parameter: "
                        "port 443 is serving plain HTTP, so "
                        "browsers starting a TLS handshake get "
                        "an HTTP response and fail with a "
                        "protocol error, while anything that "
                        "does connect sends credentials in the "
                        "clear on the port everyone assumes is "
                        "encrypted. Add ssl (listen 443 ssl;) "
                        "with a certificate, or move the plain "
                        "listener to port 80"
                        % (directive.args[0], block.describe()))
        self._check_tls_servers()

    def _check_tls_servers(self):
        has_ssl_server = any(_is_ssl_server(s)
                             for s in self.servers)
        for server in self.servers:
            if _is_ssl_server(server):
                stapling = server.inherited("ssl_stapling")
                if stapling is None or not stapling.args \
                        or stapling.args[0] != "on":
                    self.add_block(
                        server, "NG026",
                        "%s serves TLS without ssl_stapling "
                        "on: clients that check revocation must "
                        "contact the CA themselves (slow, and a "
                        "privacy leak) or skip the check when "
                        "the OCSP responder is unreachable. "
                        "Enable ssl_stapling on; with "
                        "ssl_stapling_verify on;, a resolver, "
                        "and ssl_trusted_certificate set to the "
                        "chain" % server.describe())
                header_block = server.nearest_with("add_header")
                names = []
                if header_block is not None:
                    names = [n.lower() for n in _header_names(
                        header_block, "add_header")]
                if "strict-transport-security" not in names:
                    self.add_block(
                        server, "NG027",
                        "%s serves TLS but no "
                        "Strict-Transport-Security header is "
                        "set at server or http level: a "
                        "returning visitor can still be "
                        "downgraded to plain HTTP by a network "
                        "attacker on their first request of the "
                        "day. Add add_header "
                        "Strict-Transport-Security "
                        "\"max-age=31536000\" always; once you "
                        "are sure every subdomain is HTTPS-"
                        "ready" % server.describe())
            elif has_ssl_server:
                self._check_plain_http_server(server)
        # NG033, missing half: an http block that never turns
        # server_tokens off leaves the version banner on.
        for block in self.root.children:
            if block.kind != "http" or block.has("server_tokens"):
                continue
            if any(node.has("server_tokens")
                   and node.first("server_tokens").args
                   and node.first("server_tokens").args[0] == "on"
                   for node in block.walk()):
                continue  # explicit on already reported
            servers = [b for b in block.children
                       if b.kind == "server"]
            if servers and all(
                    (s.first("server_tokens") is not None
                     and s.first("server_tokens").args
                     and s.first("server_tokens").args[0] == "off")
                    for s in servers):
                continue
            self.add_block(
                block, "NG033",
                "no server_tokens off anywhere in this http "
                "block, and on is the default: error pages "
                "and the Server header advertise the exact "
                "nginx version to anyone who asks. Set "
                "server_tokens off; at http level",
                severity="info")

    # NG029
    def _check_plain_http_server(self, server):
        plain_listen = False
        for directive in server.dirs("listen"):
            addr, port, params = _listen_parts(directive)
            if port == "80" and "ssl" not in params \
                    and addr not in ("127.0.0.1", "[::1]"):
                plain_listen = True
        if not plain_listen:
            return
        serves = any(
            node.has(name)
            for node in server.walk()
            for name in ("root", "proxy_pass", "fastcgi_pass",
                         "try_files", "alias"))
        if not serves:
            return
        redirects = False
        # Only a server-level redirect, or one in location /,
        # sends the whole site to HTTPS; a redirect buried in
        # some other location does not.
        redirect_scopes = [server] + [
            node for node in server.children
            if _location_path(node) == ("", "/")]
        for node in redirect_scopes:
            for directive in node.directives:
                if directive.name == "return" \
                        and len(directive.args) > 1 \
                        and directive.args[1].startswith(
                            "https://"):
                    redirects = True
                if directive.name == "rewrite" \
                        and len(directive.args) > 1 \
                        and directive.args[1].startswith(
                            "https://"):
                    redirects = True
        if redirects:
            return
        names = server.directive_args("server_name")
        if names and all(n in ("localhost", "127.0.0.1")
                         for n in names):
            return
        self.add_block(
            server, "NG029",
            "%s listens on plain HTTP and serves content "
            "while another server in this file serves HTTPS: "
            "visitors who arrive on http:// stay there, with "
            "cookies and credentials in the clear, instead of "
            "being sent to the encrypted site. Make the port "
            "80 server only redirect (return 301 "
            "https://$host$request_uri;), keeping at most an "
            "ACME challenge location" % server.describe())

    # NG030, NG031, NG032
    def _check_redirects_and_rewrites(self):
        for block in self.blocks:
            for directive in block.directives:
                if directive.name == "return" \
                        and len(directive.args) > 1 \
                        and directive.args[0] in (
                            "301", "302", "303", "307", "308"):
                    self._check_redirect_target(
                        directive, directive.args[1], block)
                elif directive.name == "rewrite" \
                        and len(directive.args) > 1:
                    flag = directive.args[-1] if len(
                        directive.args) > 2 else None
                    if flag in ("redirect", "permanent"):
                        self._check_redirect_target(
                            directive, directive.args[1], block)
                    elif block.kind == "location" \
                            and flag not in ("last", "break") \
                            and not directive.args[1].startswith(
                                ("http://", "https://")):
                        self.add_dir(
                            directive, "NG031",
                            "rewrite without a flag in %s: after "
                            "the rewrite phase, a changed URI "
                            "makes nginx search for a new "
                            "location from scratch, so the "
                            "request may land in a different "
                            "location than the one written here "
                            "(or loop back into this one). Say "
                            "what you mean: last to re-run "
                            "location matching, break to serve "
                            "from this location"
                            % block.describe())
                elif directive.name == "error_page":
                    self._check_error_page(directive, block)

    def _check_redirect_target(self, directive, target, block):
        if ("$uri" in target or "$document_uri" in target) \
                and "$args" not in target \
                and "$query_string" not in target \
                and "$request_uri" not in target \
                and "$is_args" not in target:
            self.add_dir(
                directive, "NG030",
                "redirect to %s in %s uses $uri, which is the "
                "normalized, decoded path with no query "
                "string: /search?q=nginx redirects to /search "
                "and the arguments are silently lost. Use "
                "$request_uri to preserve the original path "
                "and query exactly, or append $is_args$args"
                % (target, block.describe()))

    def _check_error_page(self, directive, block):
        for arg in directive.args[:-1]:
            match = re.match(r"=(\d{3})$", arg)
            if match and match.group(1).startswith("2"):
                self.add_dir(
                    directive, "NG032",
                    "error_page %s rewrites the status to %s "
                    "in %s: clients, crawlers and uptime "
                    "checks see success for a URL that does "
                    "not exist (soft 404), so broken links "
                    "get indexed and monitoring stays green "
                    "while the page is gone. Drop the =%s to "
                    "keep the original error status, unless "
                    "this is a single-page app shell that "
                    "really should answer 200"
                    % (" ".join(directive.args),
                       match.group(1), block.describe(),
                       match.group(1)))
                return

    # NG044, NG051
    def _check_misc_directives(self):
        for block in self.blocks:
            for directive in block.directives:
                if directive.name == "worker_processes" \
                        and directive.args \
                        and directive.args[0] == "1":
                    self.add_dir(
                        directive, "NG044",
                        "worker_processes 1: a single worker "
                        "process handles every connection, so "
                        "one blocking disk read or a CPU-heavy "
                        "TLS handshake stalls the whole server "
                        "and extra cores sit idle. Use "
                        "worker_processes auto; unless this is "
                        "a deliberately tiny container")
                elif directive.name == "merge_slashes" \
                        and directive.args \
                        and directive.args[0] == "off":
                    self.add_dir(
                        directive, "NG051",
                        "merge_slashes off in %s: //admin no "
                        "longer matches location /admin, so "
                        "requests with doubled slashes slip "
                        "past the location rules (auth, rate "
                        "limits) written for the single-slash "
                        "path while many backends normalize "
                        "them back. Leave merge_slashes on "
                        "unless a backend genuinely "
                        "distinguishes // in paths"
                        % block.describe())

    # NG035-NG039
    def _check_access_control(self):
        for block in self.blocks:
            for directive in block.directives:
                if directive.name == "auth_basic" \
                        and directive.args \
                        and directive.args[0] != "off":
                    server = _server_of(block)
                    if server is None:
                        continue
                    if _is_ssl_server(server):
                        continue
                    if not server.has("listen"):
                        continue
                    self.add_dir(
                        directive, "NG035",
                        "auth_basic in %s, which does not "
                        "serve TLS: Basic credentials are only "
                        "base64-encoded, so the username and "
                        "password cross the network readable "
                        "by anyone on the path and are replayed "
                        "on every request. Serve this over "
                        "HTTPS, or put the authentication "
                        "behind a TLS-terminating proxy you "
                        "trust" % server.describe())
                elif directive.name == "set_real_ip_from" \
                        and directive.args \
                        and directive.args[0] in (
                            "0.0.0.0/0", "::/0"):
                    self.add_dir(
                        directive, "NG037",
                        "set_real_ip_from %s trusts the "
                        "forwarded-for header from every "
                        "address on the internet: any client "
                        "can claim to be any IP, defeating IP "
                        "allowlists, rate limits keyed on "
                        "$remote_addr, and the meaning of your "
                        "access logs. List only the actual "
                        "proxy/CDN ranges in front of nginx"
                        % directive.args[0])
                elif directive.name == "dav_methods":
                    methods = [a.lower() for a in directive.args
                               if a.lower() in DAV_WRITE_METHODS]
                    if methods and not self._has_access_guard(
                            block):
                        self.add_dir(
                            directive, "NG038",
                            "dav_methods %s in %s with no "
                            "auth_basic and no allow/deny in "
                            "scope: WebDAV write methods are "
                            "open to anyone who can reach the "
                            "server, so unauthenticated clients "
                            "can upload, overwrite and delete "
                            "files under the root. Add "
                            "authentication and an IP allowlist, "
                            "or drop the write methods"
                            % (" ".join(methods).upper(),
                               block.describe()))
                elif directive.name == "stub_status" \
                        and not (directive.args
                                 and directive.args[0] == "off"):
                    guard = block.nearest_with("allow")
                    deny = block.nearest_with("deny")
                    fenced = False
                    if deny is not None and any(
                            d.args and d.args[0] == "all"
                            for d in deny.dirs("deny")):
                        fenced = True
                    if guard is not None and any(
                            d.args and d.args[0] != "all"
                            for d in guard.dirs("allow")):
                        fenced = fenced or deny is not None
                    if not fenced:
                        self.add_dir(
                            directive, "NG039",
                            "stub_status in %s is reachable "
                            "without an allow/deny fence: anyone "
                            "can read active connections and "
                            "request counters, which is free "
                            "reconnaissance for timing an attack "
                            "and confirming one worked. Restrict "
                            "it (allow 127.0.0.1; deny all;) or "
                            "move it to a loopback-only server"
                            % block.describe())
            self._check_allow_deny_order(block)

    def _has_access_guard(self, block):
        for node in block.chain():
            for directive in node.directives:
                if directive.name == "auth_basic" \
                        and directive.args \
                        and directive.args[0] != "off":
                    return True
                if directive.name in ("allow", "deny"):
                    return True
        return False

    def _check_allow_deny_order(self, block):
        rules = [d for d in block.directives
                 if d.name in ("allow", "deny")]
        for index, directive in enumerate(rules):
            if directive.args and directive.args[0] == "all" \
                    and index < len(rules) - 1:
                later = rules[index + 1]
                self.add_dir(
                    directive, "NG036",
                    "%s all; in %s comes before %s %s;: "
                    "allow/deny rules are checked in order "
                    "and the first match wins, so every rule "
                    "after %s all; is dead and never applies. "
                    "Put the specific rules first and the "
                    "catch-all last"
                    % (directive.name, block.describe(),
                       later.name,
                       later.args[0] if later.args else "",
                       directive.name))
                return

    # NG040, NG041
    def _check_fastcgi(self):
        for block in self.locations:
            modifier, path = _location_path(block)
            if not block.has("fastcgi_pass"):
                continue
            if block.has("internal"):
                continue
            is_php = bool(path) and (
                (modifier in ("~", "~*")
                 and re.search(r"\\\.php", path))
                or (modifier == "" and path.endswith(".php")))
            if not is_php:
                continue
            guarded = False
            for directive in block.dirs("try_files"):
                if directive.args and re.match(
                        r"=(404|403)$", directive.args[-1]):
                    guarded = True
            if not guarded:
                self.add_block(
                    block, "NG040",
                    "%s passes to PHP-FPM with no try_files "
                    "$uri =404; guard: with cgi.fix_pathinfo "
                    "enabled (the PHP default), a request like "
                    "/uploads/avatar.jpg/evil.php makes PHP "
                    "execute the uploaded image as code, the "
                    "classic nginx/PHP path-info hole. Add "
                    "try_files $uri =404; so only files that "
                    "really exist reach PHP-FPM, and set "
                    "cgi.fix_pathinfo=0 in php.ini"
                    % block.describe())
        for block in self.blocks:
            if block.kind not in ("location", "server"):
                continue
            own = block.dirs("fastcgi_param")
            if not own:
                continue
            if any("fastcgi" in arg
                   for directive in block.dirs("include")
                   for arg in directive.args):
                continue
            parent = None
            parent_names = []
            parent_include = False
            for node in block.ancestors():
                includes = [d for d in node.dirs("include")
                            if any("fastcgi" in arg
                                   for arg in d.args)]
                if node.has("fastcgi_param") or includes:
                    parent = node
                    parent_names = _header_names(
                        node, "fastcgi_param")
                    parent_include = bool(includes)
                    break
            if parent is None:
                continue
            own_names = {d.args[0].lower() for d in own
                         if d.args}
            dropped = [n for n in parent_names
                       if n.lower() not in own_names]
            if dropped or parent_include:
                detail = ("the included fastcgi_params"
                          if parent_include else
                          ", ".join(dropped))
                self.add_dir(
                    own[0], "NG041",
                    "fastcgi_param in %s drops %s inherited "
                    "from %s: fastcgi_param inheritance is "
                    "all-or-nothing, so SCRIPT_FILENAME and "
                    "friends from the parent level vanish and "
                    "PHP-FPM gets a request with missing "
                    "parameters. Include fastcgi_params in "
                    "this location too, after your own "
                    "fastcgi_param lines"
                    % (block.describe(), detail,
                       parent.describe()))

    # NG042, NG043
    def _check_zones_and_upstreams(self):
        req_zones = set()
        conn_zones = set()
        for block in self.blocks:
            for directive in block.directives:
                if directive.name == "limit_req_zone":
                    for arg in directive.args:
                        if arg.startswith("zone="):
                            req_zones.add(
                                arg[5:].split(":")[0])
                elif directive.name == "limit_conn_zone":
                    for arg in directive.args:
                        if arg.startswith("zone="):
                            conn_zones.add(
                                arg[5:].split(":")[0])
        for block in self.blocks:
            for directive in block.directives:
                if directive.name == "limit_req":
                    for arg in directive.args:
                        if arg.startswith("zone="):
                            zone = arg[5:]
                            if zone not in req_zones:
                                self.add_dir(
                                    directive, "NG042",
                                    "limit_req uses zone \"%s\" "
                                    "but no limit_req_zone "
                                    "defines it in this file: "
                                    "nginx fails to start with "
                                    "\"zero size shared memory "
                                    "zone\" if it is not defined "
                                    "in an included file either. "
                                    "Define limit_req_zone ... "
                                    "zone=%s:10m rate=...; at "
                                    "http level"
                                    % (zone, zone))
                elif directive.name == "limit_conn" \
                        and directive.args:
                    zone = directive.args[0]
                    if zone not in conn_zones:
                        self.add_dir(
                            directive, "NG042",
                            "limit_conn uses zone \"%s\" but no "
                            "limit_conn_zone defines it in this "
                            "file: nginx fails to start if it "
                            "is not defined in an included file "
                            "either. Define limit_conn_zone "
                            "$binary_remote_addr zone=%s:10m; "
                            "at http level" % (zone, zone))
            if block.kind == "upstream" \
                    and not block.has("keepalive"):
                self.add_block(
                    block, "NG043",
                    "%s has no keepalive directive: nginx "
                    "opens a fresh TCP connection to a backend "
                    "for every request and closes it after, "
                    "paying a handshake (and, for TLS "
                    "backends, a full TLS negotiation) per "
                    "request and churning ephemeral ports "
                    "under load. Add keepalive 32; here and "
                    "proxy_http_version 1.1 with proxy_set_"
                    "header Connection \"\"; in the locations "
                    "that use it" % block.describe())

    # NG045, NG046, NG047
    def _check_logging(self):
        for block in self.blocks:
            for directive in block.directives:
                if directive.name == "access_log" \
                        and directive.args \
                        and directive.args[0] == "off":
                    self.add_dir(
                        directive, "NG045",
                        "access_log off in %s: requests here "
                        "leave no record, so after an incident "
                        "there is nothing to reconstruct who "
                        "asked for what, and abuse is invisible "
                        "while it happens. Keep access logging "
                        "on (rotate or ship the logs instead) "
                        "unless this is a health-check location"
                        % (block.describe() if block.kind
                           else "the top level"))
                elif directive.name == "error_log" \
                        and any(arg.startswith("debug")
                                for arg in directive.args):
                    self.add_dir(
                        directive, "NG046",
                        "error_log at debug level in %s: debug "
                        "logging is voluminous enough to slow "
                        "the server and fill disks, and it "
                        "records request internals you do not "
                        "want sitting in a log file. Use warn "
                        "or error in production and raise the "
                        "level only while diagnosing"
                        % (block.describe() if block.kind
                           else "the top level"))
                elif directive.name == "log_format":
                    joined = " ".join(directive.args)
                    leaked = [var for var in LOG_SECRET_VARS
                              if var in joined]
                    if leaked:
                        self.add_dir(
                            directive, "NG047",
                            "log_format %s records %s: "
                            "credentials and session cookies "
                            "written to the access log end up in "
                            "log aggregation, backups and every "
                            "laptop that downloads them, usable "
                            "long after the request. Log a "
                            "request id or a hashed identifier "
                            "instead, and rotate anything "
                            "already logged"
                            % (directive.args[0]
                               if directive.args else "",
                               ", ".join(leaked)))

    # NG048, NG049
    def _check_servers(self):
        by_socket = {}
        for server in self.servers:
            listens = server.dirs("listen")
            if not listens:
                by_socket.setdefault(("*", "80"), []).append(
                    (server, None))
            for directive in listens:
                addr, port, params = _listen_parts(directive)
                if port is None:
                    continue
                by_socket.setdefault((addr, port), []).append(
                    (server, directive))
        for (addr, port), entries in sorted(by_socket.items()):
            servers = []
            for server, _ in entries:
                if server not in servers:
                    servers.append(server)
            if len(servers) < 2:
                continue
            has_default = any(
                directive is not None
                and "default_server" in _listen_parts(
                    directive)[2]
                for _, directive in entries)
            if not has_default:
                first = servers[0]
                self.add_block(
                    first, "NG048",
                    "%d servers listen on %s:%s and none is "
                    "marked default_server, so the first one "
                    "(%s) silently becomes the catch-all: "
                    "requests with an unknown or missing Host "
                    "header are served by it instead of being "
                    "rejected. Mark the intended catch-all "
                    "with default_server (often a server that "
                    "just returns 444) so the choice is "
                    "explicit" % (len(servers), addr, port,
                                  first.describe()))
        seen_names = {}
        for server in self.servers:
            ports = set()
            for directive in server.dirs("listen"):
                _, port, _ = _listen_parts(directive)
                if port:
                    ports.add(port)
            if not ports:
                ports = {"80"}
            for directive in server.dirs("server_name"):
                for name in directive.args:
                    if name in ("_", ""):
                        continue
                    for port in sorted(ports):
                        key = (name.lower(), port)
                        if key in seen_names \
                                and seen_names[key] is not server:
                            self.add_dir(
                                directive, "NG049",
                                "server_name %s on port %s is "
                                "already claimed by %s: nginx "
                                "warns \"conflicting server "
                                "name\" at startup and ignores "
                                "this one, so this server never "
                                "receives the traffic its name "
                                "suggests. Remove the duplicate "
                                "or merge the two servers"
                                % (name, port,
                                   seen_names[key].describe()))
                        else:
                            seen_names[key] = server


def scan_text(text, filename="<stdin>"):
    """Scan nginx config *text* and return a list of Finding.

    A file that is not recognizably nginx config yields an
    ``NG001`` finding rather than an exception or a silent
    skip. An empty file is a valid fragment and is clean.
    """
    return _Scanner(text, filename).run()


def scan_file(path):
    """Read and scan one file. Raises OSError if unreadable."""
    with open(path, "rb") as fh:
        raw = fh.read()
    return scan_text(raw.decode("utf-8", errors="replace"),
                     filename=path)


def _collect_paths(paths):
    """Expand directories to their *.conf files."""
    files = []
    errors = []
    for path in paths:
        if path == "-":
            files.append(path)
        elif os.path.isdir(path):
            found = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs
                                 if d not in SKIP_DIRS)
                for name in sorted(names):
                    if name.endswith(".conf"):
                        found.append(os.path.join(root, name))
            if not found:
                errors.append("nginx-traps: no *.conf "
                              "files under %s" % path)
            files.extend(found)
        elif os.path.isfile(path):
            files.append(path)
        else:
            errors.append(
                "nginx-traps: %s: no such file or "
                "directory" % path)
    return files, errors


def _parse_rule_list(value, parser, flag):
    """Resolve a comma-separated code/slug list to codes."""
    codes = set()
    slug_to_code = {slug: code for code, slug in RULES.items()}
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        if item.upper() in RULES:
            codes.add(item.upper())
        elif item.lower() in slug_to_code:
            codes.add(slug_to_code[item.lower()])
        else:
            parser.error("unknown rule %r for %s (try "
                         "--list-rules)" % (item, flag))
    return codes


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="nginx-traps",
        description="Scan nginx config files for traps that "
                    "nothing complains about: if-in-location, "
                    "add_header inheritance dropping security "
                    "headers, alias trailing-slash path "
                    "traversal, proxy_pass URI prefix "
                    "stripping, weak TLS protocols and "
                    "ciphers, auth_basic without TLS, public "
                    "stub_status, PHP path-info execution, "
                    "and more. It complements nginx -t, gixy "
                    "and nginxconfig.io rather than replacing "
                    "them. Exit code: 0 clean (info findings "
                    "don't count), 1 warning or error "
                    "findings, 2 usage problems or unreadable "
                    "files.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="nginx config files to scan; a "
                             "directory is scanned "
                             "recursively for *.conf, and - "
                             "reads standard input")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    parser.add_argument("--format", choices=("text", "json"),
                        default=None, help="output format")
    parser.add_argument(
        "--min-severity",
        choices=("error", "warning", "info"),
        default="info",
        help="only report findings at this severity or "
             "above (default: info, i.e. everything); "
             "filtered-out findings do not affect the "
             "exit code")
    parser.add_argument(
        "--select", default=None, metavar="RULES",
        help="only report these rules, comma-separated "
             "codes (NG004) or slugs "
             "(add-header-inheritance-drop)")
    parser.add_argument(
        "--ignore", default=None, metavar="RULES",
        help="do not report these rules, comma-separated "
             "codes or slugs; applied after --select")
    parser.add_argument(
        "--list-rules", action="store_true",
        help="list every rule code, slug and severity, "
             "then exit")
    parser.add_argument("--version", action="version",
                        version="nginx-traps " + __version__)
    args = parser.parse_args(argv)
    if args.list_rules:
        for code in sorted(RULES):
            print("%s %s %s" % (code, SEVERITIES[code],
                                RULES[code]))
        return 0
    if not args.paths:
        parser.error("give at least one nginx config file, "
                     "directory, or - for stdin")
    select = (_parse_rule_list(args.select, parser, "--select")
              if args.select else None)
    ignore = (_parse_rule_list(args.ignore, parser, "--ignore")
              if args.ignore else set())
    as_json = args.json or args.format == "json"
    min_rank = SEVERITY_RANK[args.min_severity]

    files, errors = _collect_paths(args.paths)
    for message in errors:
        print(message, file=sys.stderr)
    unreadable = bool(errors)

    all_findings = []
    scanned = 0
    for path in files:
        try:
            if path == "-":
                found = scan_text(sys.stdin.read(),
                                  filename="<stdin>")
            else:
                found = scan_file(path)
        except OSError as exc:
            print("nginx-traps: %s: %s"
                  % (path, exc.strerror or exc),
                  file=sys.stderr)
            unreadable = True
            continue
        scanned += 1
        all_findings.extend(
            f for f in found
            if SEVERITY_RANK[f.severity] <= min_rank
            and (select is None or f.code in select)
            and f.code not in ignore)

    counts = {"error": 0, "warning": 0, "info": 0}
    for finding in all_findings:
        counts[finding.severity] += 1

    if as_json:
        print(json.dumps({
            "files": scanned,
            "findings": [f.as_dict() for f in all_findings],
            "summary": counts,
        }, indent=2, ensure_ascii=True))
    else:
        for finding in all_findings:
            print(finding)
        print("nginx-traps: %d file(s), %d error(s), "
              "%d warning(s), %d info"
              % (scanned, counts["error"],
                 counts["warning"], counts["info"]))

    if unreadable:
        return 2
    if counts["error"] or counts["warning"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
