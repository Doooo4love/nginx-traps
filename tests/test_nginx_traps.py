import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from nginx_traps import RULES, main, scan_file, scan_text  # noqa: E402
from nginx_traps.cli import SEVERITIES  # noqa: E402


def codes(source, filename="<stdin>"):
    return [f.code for f in scan_text(source, filename=filename)]


def run_cli(argv, stdin_text=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        if stdin_text is None:
            rc = main(argv)
        else:
            with mock.patch.object(sys, "stdin",
                                   io.StringIO(stdin_text)):
                rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


CLEAN = """
user www-data;
worker_processes auto;
error_log /var/log/nginx/error.log warn;
pid /run/nginx.pid;

events {
    worker_connections 1024;
}

http {
    include /etc/nginx/mime.types;
    server_tokens off;
    access_log /var/log/nginx/access.log;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_tickets off;

    upstream backend {
        server 127.0.0.1:8000;
        keepalive 32;
    }

    server {
        listen 80;
        server_name example.com;
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl default_server;
        server_name example.com;
        ssl_certificate /etc/nginx/ssl/example.com.pem;
        ssl_certificate_key /etc/nginx/ssl/example.com.key;
        ssl_stapling on;
        resolver 1.1.1.1;
        client_max_body_size 20m;
        add_header Strict-Transport-Security
            "max-age=31536000" always;

        location / {
            proxy_pass http://backend;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Forwarded-For
                $proxy_add_x_forwarded_for;
            proxy_set_header Connection "";
        }

        location /static/ {
            alias /var/www/static/;
        }

        location ~ \\.php$ {
            try_files $uri =404;
            fastcgi_pass 127.0.0.1:9000;
            include fastcgi_params;
        }

        location = /nginx_status {
            stub_status;
            allow 127.0.0.1;
            deny all;
        }
    }
}
"""


class TrapTestCase(unittest.TestCase):
    def assertCode(self, source, code):
        self.assertIn(code, codes(source),
                      "%s not in %s" % (code, codes(source)))

    def assertNoCode(self, source, code):
        self.assertNotIn(code, codes(source),
                         "%s unexpectedly in %s"
                         % (code, codes(source)))


class TestCleanAndStructure(TrapTestCase):
    def test_clean_config_is_clean(self):
        self.assertEqual(codes(CLEAN), [])

    def test_empty_file_is_clean(self):
        self.assertEqual(codes(""), [])

    def test_comment_only_is_clean(self):
        self.assertEqual(codes("# autoindex on;\n# listen 443;\n"),
                         [])

    def test_unbalanced_open_brace(self):
        self.assertCode("server { listen 80;", "NG001")

    def test_unmatched_close_brace(self):
        self.assertCode("}", "NG001")

    def test_missing_semicolon_before_brace(self):
        self.assertCode("server { listen 80 }", "NG001")

    def test_missing_semicolon_at_eof(self):
        self.assertCode("worker_processes auto", "NG001")

    def test_garbage_text(self):
        self.assertCode("hello world", "NG001")

    def test_braces_in_quoted_string_ignored(self):
        src = "server { listen 80; location / { " \
              "return 200 'ok } ; {'; } }"
        self.assertNoCode(src, "NG001")

    def test_semicolon_in_quoted_string_ignored(self):
        src = 'server { listen 80; location / { ' \
              'add_header X-Test "a;b" always; } }'
        self.assertNoCode(src, "NG001")

    def test_variable_braces_ignored(self):
        src = "server { listen 80; location / { " \
              "return 301 https://$host${request_uri}; } }"
        self.assertEqual(codes(src), [])

    def test_regex_quantifier_braces_ignored(self):
        src = r"server { listen 80; location ~ ^/item/\d{2,3}$" \
              " { return 200 'x'; } }"
        self.assertNoCode(src, "NG001")

    def test_comment_after_directive(self):
        src = "server { listen 80; # autoindex on;\n" \
              "location / { return 200 'x'; } }"
        self.assertNoCode(src, "NG034")

    def test_commented_out_block_ignored(self):
        src = "# server { listen 443; }\n" \
              "server { listen 80; location / { " \
              "return 200 'x'; } }"
        self.assertNoCode(src, "NG028")

    def test_multiple_directives_one_line(self):
        src = "server { listen 80; autoindex on; }"
        self.assertCode(src, "NG034")

    def test_directive_spanning_lines(self):
        src = "server {\n listen 80;\n location / {\n" \
              " proxy_pass\n http://backend;\n }\n}"
        self.assertCode(src, "NG014")

    def test_map_block_parses(self):
        src = "map $http_upgrade $connection_upgrade { " \
              "default upgrade; '' close; }"
        self.assertEqual(codes(src), [])

    def test_geo_block_parses(self):
        src = "geo $limited { default 1; 127.0.0.1 0; }"
        self.assertEqual(codes(src), [])

    def test_types_block_parses(self):
        src = "http { server_tokens off; types { " \
              "text/html html; text/css css; } }"
        self.assertEqual(codes(src), [])

    def test_events_missing_in_main_config(self):
        src = "user www-data; worker_processes auto; " \
              "http { server_tokens off; }"
        self.assertCode(src, "NG052")

    def test_events_present_no_finding(self):
        src = "user www-data; events { worker_connections 512; }" \
              " http { server_tokens off; }"
        self.assertNoCode(src, "NG052")

    def test_http_fragment_without_main_directives(self):
        src = "http { server_tokens off; }"
        self.assertNoCode(src, "NG052")

    def test_duplicate_root(self):
        src = "server { listen 80; root /var/www; root /srv; }"
        self.assertCode(src, "NG053")

    def test_duplicate_proxy_pass(self):
        src = "server { listen 80; location / { " \
              "proxy_pass http://a; proxy_pass http://b; } }"
        self.assertCode(src, "NG053")

    def test_duplicate_client_max_body_size(self):
        src = "server { listen 80; client_max_body_size 1m; " \
              "client_max_body_size 2m; }"
        self.assertCode(src, "NG053")

    def test_multiple_listen_is_fine(self):
        src = "server { listen 80; listen [::]:80; " \
              "location / { return 200 'x'; } }"
        self.assertNoCode(src, "NG053")

    def test_multiple_ssl_certificate_is_fine(self):
        src = "server { listen 443 ssl; " \
              "ssl_certificate /etc/ssl/rsa.pem; " \
              "ssl_certificate /etc/ssl/ecdsa.pem; }"
        self.assertNoCode(src, "NG053")

    def test_finding_fields(self):
        found = scan_text("server {\n    autoindex on;\n}",
                          filename="x.conf")
        auto = [f for f in found if f.code == "NG034"][0]
        self.assertEqual(auto.file, "x.conf")
        self.assertEqual(auto.line, 2)
        self.assertEqual(auto.col, 5)
        self.assertEqual(auto.severity, "warning")
        self.assertEqual(auto.rule, "autoindex-on")
        self.assertIn("x.conf:2:5:", str(auto))
        self.assertEqual(auto.as_dict()["code"], "NG034")

    def test_rules_and_severities_agree(self):
        self.assertEqual(set(RULES), set(SEVERITIES))
        self.assertEqual(len(RULES), 53)
        for severity in SEVERITIES.values():
            self.assertIn(severity, ("error", "warning", "info"))


class TestIfAndHeaders(TrapTestCase):
    def test_if_with_return_in_location(self):
        src = "server { listen 80; location / { " \
              "if ($arg_debug = '1') { return 200 'x'; } } }"
        self.assertCode(src, "NG002")
        self.assertNoCode(src, "NG003")

    def test_if_with_rewrite_last_in_location(self):
        src = "server { listen 80; location / { " \
              "if (!-e $request_filename) { " \
              "rewrite ^ /index.php last; } } }"
        self.assertCode(src, "NG002")

    def test_if_with_try_files_is_unsafe(self):
        src = "server { listen 80; location / { " \
              "if ($request_method = POST) { " \
              "try_files $uri =404; } } }"
        self.assertCode(src, "NG003")
        self.assertNoCode(src, "NG002")

    def test_if_with_proxy_pass_is_unsafe(self):
        src = "server { listen 80; location / { " \
              "if ($host = 'a.example.com') { " \
              "proxy_pass http://backend; } } }"
        self.assertCode(src, "NG003")

    def test_if_with_add_header_is_unsafe(self):
        src = "server { listen 80; location / { " \
              "if ($https) { add_header X-Test 'y' always; } } }"
        self.assertCode(src, "NG003")

    def test_if_with_rewrite_no_last_is_unsafe(self):
        src = "server { listen 80; location / { " \
              "if ($arg_x) { rewrite ^ /y; } } }"
        self.assertCode(src, "NG003")

    def test_if_in_server_not_flagged(self):
        src = "server { listen 80; " \
              "if ($scheme = http) { return 301 https://$host; } }"
        self.assertNoCode(src, "NG002")
        self.assertNoCode(src, "NG003")

    def test_add_header_in_location_drops_server_headers(self):
        src = ("server { listen 80; "
               "add_header X-Frame-Options DENY always; "
               "add_header X-Content-Type-Options nosniff always; "
               "location /app/ { "
               "add_header Cache-Control 'no-store'; } }")
        self.assertCode(src, "NG004")

    def test_add_header_repeated_in_location_is_fine(self):
        src = ("server { listen 80; "
               "add_header X-Frame-Options DENY always; "
               "location /app/ { "
               "add_header X-Frame-Options DENY always; "
               "add_header Cache-Control 'no-store'; } }")
        self.assertNoCode(src, "NG004")

    def test_add_header_no_parent_headers(self):
        src = ("server { listen 80; location /app/ { "
               "add_header Cache-Control 'no-store'; } }")
        self.assertNoCode(src, "NG004")

    def test_add_header_in_server_drops_http_headers(self):
        src = ("http { server_tokens off; "
               "add_header X-Frame-Options DENY always; "
               "server { listen 80; "
               "add_header Cache-Control 'no-store'; } }")
        self.assertCode(src, "NG004")

    def test_add_header_nested_location_drops_parent(self):
        src = ("server { listen 80; location /app/ { "
               "add_header X-Frame-Options DENY always; "
               "location /app/admin/ { "
               "add_header Cache-Control 'no-store'; } } }")
        self.assertCode(src, "NG004")

    def test_add_header_drop_message_names_headers(self):
        src = ("server { listen 80; "
               "add_header X-Frame-Options DENY always; "
               "location /app/ { "
               "add_header Cache-Control 'no-store'; } }")
        found = [f for f in scan_text(src) if f.code == "NG004"]
        self.assertIn("X-Frame-Options", found[0].message)

    def test_security_header_without_always(self):
        src = ("server { listen 80; "
               "add_header X-Frame-Options DENY; }")
        self.assertCode(src, "NG005")

    def test_security_header_with_always(self):
        src = ("server { listen 80; "
               "add_header X-Frame-Options DENY always; }")
        self.assertNoCode(src, "NG005")

    def test_non_security_header_without_always(self):
        src = ("server { listen 80; "
               "add_header Cache-Control 'no-store'; }")
        self.assertNoCode(src, "NG005")

    def test_hsts_without_always(self):
        src = ("server { listen 443 ssl; "
               "add_header Strict-Transport-Security "
               "'max-age=31536000'; }")
        self.assertCode(src, "NG005")


class TestAliasAndLocations(TrapTestCase):
    def test_alias_missing_trailing_slash(self):
        src = ("server { listen 80; location /assets/ { "
               "alias /var/www/assets; } }")
        self.assertCode(src, "NG006")

    def test_alias_both_trailing_slashes(self):
        src = ("server { listen 80; location /assets/ { "
               "alias /var/www/assets/; } }")
        self.assertNoCode(src, "NG006")
        self.assertNoCode(src, "NG007")

    def test_alias_neither_trailing_slash(self):
        src = ("server { listen 80; location /assets { "
               "alias /var/www/assets; } }")
        self.assertNoCode(src, "NG006")
        self.assertNoCode(src, "NG007")

    def test_alias_path_traversal(self):
        src = ("server { listen 80; location /static { "
               "alias /var/www/static/; } }")
        self.assertCode(src, "NG007")

    def test_alias_traversal_message_shows_escape(self):
        src = ("server { listen 80; location /static { "
               "alias /var/www/static/; } }")
        found = [f for f in scan_text(src) if f.code == "NG007"]
        self.assertIn("/static../secret.txt", found[0].message)

    def test_alias_with_caret_tilde_traversal(self):
        src = ("server { listen 80; location ^~ /static { "
               "alias /var/www/static/; } }")
        self.assertCode(src, "NG007")

    def test_alias_regex_location_not_checked(self):
        src = (r"server { listen 80; location ~ ^/static/(.*)$ { "
               "alias /var/www/static/$1; } }")
        self.assertNoCode(src, "NG006")
        self.assertNoCode(src, "NG007")

    def test_alias_exact_location_not_checked(self):
        src = ("server { listen 80; location = /static { "
               "alias /var/www/static/; } }")
        self.assertNoCode(src, "NG007")

    def test_alias_with_variable_not_checked(self):
        src = ("server { listen 80; location /static/ { "
               "alias /var/www/$host; } }")
        self.assertNoCode(src, "NG006")

    def test_root_instead_of_alias_is_fine(self):
        src = ("server { listen 80; location /static { "
               "root /var/www; } }")
        self.assertNoCode(src, "NG007")

    def test_location_prefix_no_boundary(self):
        src = ("server { listen 80; location /api { "
               "return 200 'x'; } }")
        self.assertCode(src, "NG008")

    def test_location_prefix_with_slash(self):
        src = ("server { listen 80; location /api/ { "
               "return 200 'x'; } }")
        self.assertNoCode(src, "NG008")

    def test_location_root_prefix(self):
        src = ("server { listen 80; location / { "
               "return 200 'x'; } }")
        self.assertNoCode(src, "NG008")

    def test_location_exact_no_boundary_finding(self):
        src = ("server { listen 80; location = /api { "
               "return 200 'x'; } }")
        self.assertNoCode(src, "NG008")

    def test_location_file_path_exempt(self):
        src = ("server { listen 80; location /favicon.ico { "
               "return 204; } }")
        self.assertNoCode(src, "NG008")

    def test_location_health_exempt(self):
        src = ("server { listen 80; location /healthz { "
               "return 200 'ok'; } }")
        self.assertNoCode(src, "NG008")

    def test_autoindex_on(self):
        self.assertCode("server { listen 80; autoindex on; }",
                        "NG034")

    def test_autoindex_off(self):
        self.assertNoCode("server { listen 80; autoindex off; }",
                          "NG034")


class TestTryFiles(TrapTestCase):
    def test_try_files_with_proxy_pass(self):
        src = ("server { listen 80; location / { "
               "try_files $uri /index.html; "
               "proxy_pass http://backend; } }")
        self.assertCode(src, "NG009")

    def test_try_files_named_proxy_fallback_is_fine(self):
        src = ("server { listen 80; location / { "
               "try_files $uri @backend; } "
               "location @backend { "
               "proxy_pass http://backend; } }")
        self.assertNoCode(src, "NG009")

    def test_try_files_with_fastcgi_is_fine(self):
        src = (r"server { listen 80; location ~ \.php$ { "
               "try_files $uri =404; "
               "fastcgi_pass 127.0.0.1:9000; } }")
        self.assertNoCode(src, "NG009")

    def test_try_files_php_fallback_drops_args(self):
        src = ("server { listen 80; location / { "
               "try_files $uri $uri/ /index.php; } }")
        self.assertCode(src, "NG010")

    def test_try_files_php_fallback_with_args(self):
        src = ("server { listen 80; location / { "
               "try_files $uri $uri/ /index.php?$args; } }")
        self.assertNoCode(src, "NG010")

    def test_try_files_php_fallback_with_is_args(self):
        src = ("server { listen 80; location / { "
               "try_files $uri /index.php$is_args$args; } }")
        self.assertNoCode(src, "NG010")

    def test_try_files_html_fallback_is_fine(self):
        src = ("server { listen 80; location / { "
               "try_files $uri $uri/ /index.html; } }")
        self.assertNoCode(src, "NG010")

    def test_try_files_404_fallback_is_fine(self):
        src = ("server { listen 80; location / { "
               "try_files $uri $uri/ =404; } }")
        self.assertNoCode(src, "NG010")

    def test_try_files_undefined_named_location(self):
        src = ("server { listen 80; location / { "
               "try_files $uri @nowhere; } }")
        self.assertCode(src, "NG011")

    def test_try_files_defined_named_location(self):
        src = ("server { listen 80; location / { "
               "try_files $uri @backend; } "
               "location @backend { return 200 'x'; } }")
        self.assertNoCode(src, "NG011")

    def test_try_files_named_in_other_server_not_counted(self):
        src = ("server { listen 80; location / { "
               "try_files $uri @backend; } } "
               "server { listen 8080; "
               "location @backend { return 200 'x'; } }")
        self.assertCode(src, "NG011")


PROXY_OK = ("proxy_http_version 1.1; "
            "proxy_set_header Host $host; "
            "proxy_set_header X-Forwarded-For "
            "$proxy_add_x_forwarded_for; ")


class TestProxy(TrapTestCase):
    def test_proxy_pass_uri_replaces_prefix(self):
        src = ("server { listen 80; location /api/ { %s"
               "proxy_pass http://backend/; } }" % PROXY_OK)
        self.assertCode(src, "NG012")

    def test_proxy_pass_no_uri_is_fine(self):
        src = ("server { listen 80; location /api/ { %s"
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertNoCode(src, "NG012")

    def test_proxy_pass_uri_in_root_location(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass http://backend/; } }" % PROXY_OK)
        self.assertNoCode(src, "NG012")

    def test_proxy_pass_uri_in_regex_location_is_error(self):
        src = (r"server { listen 80; location ~ ^/api/ { %s"
               "proxy_pass http://backend/; } }" % PROXY_OK)
        found = [f for f in scan_text(src) if f.code == "NG012"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "error")

    def test_proxy_pass_variable_no_resolver(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass http://$upstream_name; } }" % PROXY_OK)
        self.assertCode(src, "NG013")

    def test_proxy_pass_variable_with_resolver(self):
        src = ("server { listen 80; resolver 1.1.1.1; "
               "location / { %s"
               "proxy_pass http://$upstream_name; } }" % PROXY_OK)
        self.assertNoCode(src, "NG013")

    def test_proxy_pass_variable_resolver_in_http(self):
        src = ("http { server_tokens off; resolver 8.8.8.8; "
               "server { listen 80; location / { %s"
               "proxy_pass http://$upstream_name; } } }"
               % PROXY_OK)
        self.assertNoCode(src, "NG013")

    def test_proxy_pass_literal_host_no_resolver_needed(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertNoCode(src, "NG013")

    def test_proxy_host_header_missing(self):
        src = ("server { listen 80; location / { "
               "proxy_pass http://backend; } }")
        self.assertCode(src, "NG014")

    def test_proxy_host_header_set(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertNoCode(src, "NG014")

    def test_proxy_host_header_inherited_from_server(self):
        src = ("server { listen 80; "
               "proxy_set_header Host $host; "
               "location / { proxy_pass http://backend; } }")
        self.assertNoCode(src, "NG014")

    def test_proxy_forwarded_headers_missing(self):
        src = ("server { listen 80; location / { "
               "proxy_set_header Host $host; "
               "proxy_pass http://backend; } }")
        self.assertCode(src, "NG015")

    def test_proxy_x_real_ip_counts(self):
        src = ("server { listen 80; location / { "
               "proxy_set_header Host $host; "
               "proxy_set_header X-Real-IP $remote_addr; "
               "proxy_pass http://backend; } }")
        self.assertNoCode(src, "NG015")

    def test_proxy_http_version_default(self):
        src = ("server { listen 80; location / { "
               "proxy_pass http://backend; } }")
        self.assertCode(src, "NG016")

    def test_proxy_http_version_11(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertNoCode(src, "NG016")

    def test_proxy_http_version_10_explicit(self):
        src = ("server { listen 80; location / { "
               "proxy_http_version 1.0; "
               "proxy_pass http://backend; } }")
        self.assertCode(src, "NG016")

    def test_websocket_headers_missing(self):
        src = ("server { listen 80; location /ws/ { %s"
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertCode(src, "NG017")

    def test_websocket_headers_present(self):
        src = ("server { listen 80; location /ws/ { %s"
               "proxy_set_header Upgrade $http_upgrade; "
               "proxy_set_header Connection 'upgrade'; "
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertNoCode(src, "NG017")

    def test_upgrade_without_connection(self):
        src = ("server { listen 80; location /socket/ { %s"
               "proxy_set_header Upgrade $http_upgrade; "
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertCode(src, "NG017")

    def test_plain_location_no_websocket_finding(self):
        src = ("server { listen 80; location /api/ { %s"
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertNoCode(src, "NG017")

    def test_proxy_next_upstream_non_idempotent(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass http://backend; "
               "proxy_next_upstream error timeout "
               "non_idempotent; } }" % PROXY_OK)
        self.assertCode(src, "NG018")

    def test_proxy_next_upstream_default_is_fine(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass http://backend; "
               "proxy_next_upstream error timeout; } }"
               % PROXY_OK)
        self.assertNoCode(src, "NG018")

    def test_proxy_set_header_inheritance_drop(self):
        src = ("server { listen 80; "
               "proxy_set_header Host $host; "
               "proxy_set_header X-Forwarded-For "
               "$proxy_add_x_forwarded_for; "
               "location /app/ { "
               "proxy_set_header X-Request-Id $request_id; "
               "proxy_pass http://backend; } }")
        self.assertCode(src, "NG019")

    def test_proxy_set_header_repeated_is_fine(self):
        src = ("server { listen 80; "
               "proxy_set_header Host $host; "
               "location /app/ { "
               "proxy_set_header Host $host; "
               "proxy_set_header X-Request-Id $request_id; "
               "proxy_pass http://backend; } }")
        self.assertNoCode(src, "NG019")

    def test_proxy_ssl_verify_off(self):
        src = ("server { listen 80; location / { %s"
               "proxy_ssl_verify off; "
               "proxy_pass https://backend; } }" % PROXY_OK)
        found = [f for f in scan_text(src) if f.code == "NG020"]
        self.assertEqual(found[0].severity, "warning")

    def test_proxy_ssl_verify_missing_is_info(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass https://backend; } }" % PROXY_OK)
        found = [f for f in scan_text(src) if f.code == "NG020"]
        self.assertEqual(found[0].severity, "info")

    def test_proxy_ssl_verify_on(self):
        src = ("server { listen 80; location / { %s"
               "proxy_ssl_verify on; "
               "proxy_pass https://backend; } }" % PROXY_OK)
        self.assertNoCode(src, "NG020")

    def test_proxy_http_upstream_no_verify_finding(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertNoCode(src, "NG020")


class TestBodySizeAndTls(TrapTestCase):
    def test_connection_empty_is_keepalive_not_websocket(self):
        src = ("server { listen 80; location / { %s"
               "proxy_set_header Connection ''; "
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertNoCode(src, "NG017")

    def test_client_max_body_size_default(self):
        src = ("server { listen 80; location / { %s"
               "proxy_pass http://backend; } }" % PROXY_OK)
        self.assertCode(src, "NG021")

    def test_client_max_body_size_set_in_server(self):
        src = ("server { listen 80; client_max_body_size 20m; "
               "location / { %sproxy_pass http://backend; } }"
               % PROXY_OK)
        self.assertNoCode(src, "NG021")

    def test_client_max_body_size_set_in_http(self):
        src = ("http { server_tokens off; "
               "client_max_body_size 20m; "
               "server { listen 80; location / { %s"
               "proxy_pass http://backend; } } }" % PROXY_OK)
        self.assertNoCode(src, "NG021")

    def test_static_server_no_body_size_finding(self):
        src = ("server { listen 80; root /var/www; "
               "location / { try_files $uri =404; } }")
        self.assertNoCode(src, "NG021")

    def test_client_max_body_size_unlimited(self):
        src = "server { listen 80; client_max_body_size 0; }"
        self.assertCode(src, "NG022")

    def test_client_max_body_size_finite(self):
        src = "server { listen 80; client_max_body_size 100m; }"
        self.assertNoCode(src, "NG022")

    def test_ssl_protocols_tlsv1(self):
        src = "server { listen 443 ssl; " \
              "ssl_protocols TLSv1 TLSv1.2; }"
        self.assertCode(src, "NG023")

    def test_ssl_protocols_sslv3(self):
        src = "http { server_tokens off; " \
              "ssl_protocols SSLv3 TLSv1.2; }"
        self.assertCode(src, "NG023")

    def test_ssl_protocols_modern(self):
        src = "server { listen 443 ssl; " \
              "ssl_protocols TLSv1.2 TLSv1.3; }"
        self.assertNoCode(src, "NG023")

    def test_ssl_protocols_tlsv11_not_matched_as_tlsv1(self):
        # TLSv1.2/TLSv1.3 contain "TLSv1" as a substring;
        # token-exact matching must not flag them.
        src = "ssl_protocols TLSv1.2;"
        self.assertNoCode(src, "NG023")

    def test_ssl_ciphers_rc4(self):
        src = "ssl_ciphers HIGH:RC4-SHA;"
        self.assertCode(src, "NG024")

    def test_ssl_ciphers_des(self):
        src = "ssl_ciphers DES-CBC3-SHA;"
        self.assertCode(src, "NG024")

    def test_ssl_ciphers_anonymous(self):
        src = "ssl_ciphers aNULL:HIGH;"
        self.assertCode(src, "NG024")

    def test_ssl_ciphers_exclusions_are_fine(self):
        src = "ssl_ciphers HIGH:!aNULL:!MD5:!RC4;"
        self.assertNoCode(src, "NG024")

    def test_ssl_ciphers_modern_list(self):
        src = ("ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:"
               "ECDHE-RSA-AES256-GCM-SHA384;")
        self.assertNoCode(src, "NG024")

    def test_ssl_session_tickets_on(self):
        self.assertCode("ssl_session_tickets on;", "NG025")

    def test_ssl_session_tickets_off(self):
        self.assertNoCode("ssl_session_tickets off;", "NG025")

    def test_ssl_stapling_missing(self):
        src = "server { listen 443 ssl; server_name a.com; }"
        self.assertCode(src, "NG026")

    def test_ssl_stapling_on(self):
        src = ("server { listen 443 ssl; ssl_stapling on; "
               "server_name a.com; }")
        self.assertNoCode(src, "NG026")

    def test_ssl_stapling_inherited_from_http(self):
        src = ("http { server_tokens off; ssl_stapling on; "
               "server { listen 443 ssl; } }")
        self.assertNoCode(src, "NG026")

    def test_hsts_missing(self):
        src = "server { listen 443 ssl; server_name a.com; }"
        self.assertCode(src, "NG027")

    def test_hsts_present(self):
        src = ("server { listen 443 ssl; "
               "add_header Strict-Transport-Security "
               "'max-age=31536000' always; }")
        self.assertNoCode(src, "NG027")

    def test_hsts_only_in_location_still_missing(self):
        src = ("server { listen 443 ssl; location / { "
               "add_header Strict-Transport-Security "
               "'max-age=31536000' always; } }")
        self.assertCode(src, "NG027")

    def test_listen_443_without_ssl(self):
        src = "server { listen 443; server_name a.com; }"
        self.assertCode(src, "NG028")

    def test_listen_443_with_ssl(self):
        src = "server { listen 443 ssl; server_name a.com; }"
        self.assertNoCode(src, "NG028")

    def test_listen_ipv6_443_without_ssl(self):
        src = "server { listen [::]:443; server_name a.com; }"
        self.assertCode(src, "NG028")

    def test_listen_8443_without_ssl_not_flagged(self):
        src = "server { listen 8443; server_name a.com; }"
        self.assertNoCode(src, "NG028")

    def test_http_server_no_redirect_with_https_sibling(self):
        src = ("server { listen 80; server_name a.com; "
               "root /var/www; location / { "
               "try_files $uri =404; } } "
               "server { listen 443 ssl; server_name a.com; }")
        self.assertCode(src, "NG029")

    def test_http_server_redirecting_is_fine(self):
        src = ("server { listen 80; server_name a.com; "
               "return 301 https://$host$request_uri; } "
               "server { listen 443 ssl; server_name a.com; }")
        self.assertNoCode(src, "NG029")

    def test_http_only_site_no_redirect_finding(self):
        src = ("server { listen 80; server_name a.com; "
               "root /var/www; location / { "
               "try_files $uri =404; } }")
        self.assertNoCode(src, "NG029")

    def test_http_localhost_no_redirect_finding(self):
        src = ("server { listen 127.0.0.1:80; "
               "server_name localhost; root /var/www; "
               "location / { try_files $uri =404; } } "
               "server { listen 443 ssl; server_name a.com; }")
        self.assertNoCode(src, "NG029")


class TestRedirectsRewritesMisc(TrapTestCase):
    def test_return_redirect_drops_query(self):
        src = ("server { listen 80; location /old/ { "
               "return 301 https://example.com$uri; } }")
        self.assertCode(src, "NG030")

    def test_return_redirect_with_request_uri(self):
        src = ("server { listen 80; location / { "
               "return 301 https://example.com$request_uri; } }")
        self.assertNoCode(src, "NG030")

    def test_return_redirect_with_is_args(self):
        src = ("server { listen 80; location /old/ { "
               "return 301 https://example.com$uri$is_args$args; "
               "} }")
        self.assertNoCode(src, "NG030")

    def test_rewrite_permanent_drops_query(self):
        src = ("server { listen 80; location /old/ { "
               "rewrite ^/old/(.*)$ https://example.com/$1$uri "
               "permanent; } }")
        self.assertCode(src, "NG030")

    def test_return_200_with_uri_not_redirect(self):
        src = ("server { listen 80; location / { "
               "return 200 $uri; } }")
        self.assertNoCode(src, "NG030")

    def test_rewrite_no_flag_in_location(self):
        src = ("server { listen 80; location /legacy/ { "
               "rewrite ^/legacy/(.*)$ /new/$1; } }")
        self.assertCode(src, "NG031")

    def test_rewrite_last_flag(self):
        src = ("server { listen 80; location /legacy/ { "
               "rewrite ^/legacy/(.*)$ /new/$1 last; } }")
        self.assertNoCode(src, "NG031")

    def test_rewrite_break_flag(self):
        src = ("server { listen 80; location /legacy/ { "
               "rewrite ^/legacy/(.*)$ /new/$1 break; } }")
        self.assertNoCode(src, "NG031")

    def test_rewrite_to_url_implies_redirect(self):
        src = ("server { listen 80; location /legacy/ { "
               "rewrite ^/legacy/(.*)$ "
               "https://example.com/new/$1; } }")
        self.assertNoCode(src, "NG031")

    def test_rewrite_no_flag_in_server_not_flagged(self):
        src = ("server { listen 80; "
               "rewrite ^/legacy/(.*)$ /new/$1; }")
        self.assertNoCode(src, "NG031")

    def test_error_page_masks_status(self):
        src = ("server { listen 80; "
               "error_page 404 =200 /index.html; }")
        self.assertCode(src, "NG032")

    def test_error_page_keeps_status(self):
        src = ("server { listen 80; "
               "error_page 404 /404.html; }")
        self.assertNoCode(src, "NG032")

    def test_error_page_named_location(self):
        src = ("server { listen 80; "
               "error_page 404 = @fallback; "
               "location @fallback { return 200 'x'; } }")
        self.assertNoCode(src, "NG032")

    def test_server_tokens_on(self):
        self.assertCode("http { server_tokens on; }", "NG033")

    def test_server_tokens_off(self):
        self.assertNoCode("http { server_tokens off; }", "NG033")

    def test_server_tokens_missing_in_http_is_info(self):
        found = [f for f in scan_text("http { }")
                 if f.code == "NG033"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "info")

    def test_server_tokens_fragment_not_flagged(self):
        src = "server { listen 80; location / { " \
              "return 200 'x'; } }"
        self.assertNoCode(src, "NG033")

    def test_worker_processes_one(self):
        self.assertCode("worker_processes 1;", "NG044")

    def test_worker_processes_auto(self):
        self.assertNoCode("worker_processes auto;", "NG044")

    def test_merge_slashes_off(self):
        self.assertCode("merge_slashes off;", "NG051")

    def test_merge_slashes_on(self):
        self.assertNoCode("merge_slashes on;", "NG051")


class TestAccessControl(TrapTestCase):
    def test_auth_basic_without_tls(self):
        src = ("server { listen 80; location /admin/ { "
               "auth_basic 'Admin'; "
               "auth_basic_user_file /etc/nginx/.htpasswd; } }")
        self.assertCode(src, "NG035")

    def test_auth_basic_with_tls(self):
        src = ("server { listen 443 ssl; location /admin/ { "
               "auth_basic 'Admin'; "
               "auth_basic_user_file /etc/nginx/.htpasswd; } }")
        self.assertNoCode(src, "NG035")

    def test_auth_basic_off(self):
        src = ("server { listen 80; location / { "
               "auth_basic off; } }")
        self.assertNoCode(src, "NG035")

    def test_allow_deny_unreachable(self):
        src = ("server { listen 80; location /private/ { "
               "deny all; allow 10.0.0.0/8; } }")
        self.assertCode(src, "NG036")

    def test_allow_then_deny_all_is_correct(self):
        src = ("server { listen 80; location /private/ { "
               "allow 10.0.0.0/8; deny all; } }")
        self.assertNoCode(src, "NG036")

    def test_deny_all_alone_is_fine(self):
        src = ("server { listen 80; location /private/ { "
               "deny all; } }")
        self.assertNoCode(src, "NG036")

    def test_set_real_ip_from_world(self):
        self.assertCode("set_real_ip_from 0.0.0.0/0;", "NG037")

    def test_set_real_ip_from_ipv6_world(self):
        self.assertCode("set_real_ip_from ::/0;", "NG037")

    def test_set_real_ip_from_proxy_range(self):
        self.assertNoCode("set_real_ip_from 10.0.0.0/8;", "NG037")

    def test_dav_methods_without_auth(self):
        src = ("server { listen 80; location /files/ { "
               "dav_methods PUT DELETE MKCOL; } }")
        self.assertCode(src, "NG038")

    def test_dav_methods_with_auth(self):
        src = ("server { listen 443 ssl; location /files/ { "
               "auth_basic 'Files'; "
               "auth_basic_user_file /etc/nginx/.htpasswd; "
               "dav_methods PUT DELETE; } }")
        self.assertNoCode(src, "NG038")

    def test_dav_methods_with_allowlist(self):
        src = ("server { listen 80; location /files/ { "
               "allow 10.0.0.0/8; deny all; "
               "dav_methods PUT; } }")
        self.assertNoCode(src, "NG038")

    def test_stub_status_public(self):
        src = ("server { listen 80; location = /status { "
               "stub_status; } }")
        self.assertCode(src, "NG039")

    def test_stub_status_fenced(self):
        src = ("server { listen 80; location = /status { "
               "stub_status; allow 127.0.0.1; deny all; } }")
        self.assertNoCode(src, "NG039")

    def test_stub_status_off(self):
        src = ("server { listen 80; location = /status { "
               "stub_status off; } }")
        self.assertNoCode(src, "NG039")


class TestFastcgiZonesUpstreamsLogging(TrapTestCase):
    def test_fastcgi_php_path_info(self):
        src = (r"server { listen 80; location ~ \.php$ { "
               "fastcgi_pass 127.0.0.1:9000; "
               "include fastcgi_params; } }")
        self.assertCode(src, "NG040")

    def test_fastcgi_php_guarded(self):
        src = (r"server { listen 80; location ~ \.php$ { "
               "try_files $uri =404; "
               "fastcgi_pass 127.0.0.1:9000; } }")
        self.assertNoCode(src, "NG040")

    def test_fastcgi_php_internal_location(self):
        src = ("server { listen 80; location ~ \\.php$ { "
               "internal; fastcgi_pass 127.0.0.1:9000; } }")
        self.assertNoCode(src, "NG040")

    def test_fastcgi_non_php_location(self):
        src = ("server { listen 80; location /app/ { "
               "fastcgi_pass 127.0.0.1:9000; } }")
        self.assertNoCode(src, "NG040")

    def test_fastcgi_param_inheritance_drop(self):
        src = ("server { listen 443 ssl; "
               "include fastcgi_params; "
               "location /php/ { fastcgi_param HTTPS on; "
               "fastcgi_pass 127.0.0.1:9000; } }")
        self.assertCode(src, "NG041")

    def test_fastcgi_param_with_include_repeated(self):
        src = ("server { listen 443 ssl; "
               "include fastcgi_params; "
               "location /php/ { include fastcgi_params; "
               "fastcgi_param HTTPS on; "
               "fastcgi_pass 127.0.0.1:9000; } }")
        self.assertNoCode(src, "NG041")

    def test_fastcgi_param_no_parent(self):
        src = ("server { listen 80; location /php/ { "
               "fastcgi_param HTTPS on; "
               "fastcgi_pass 127.0.0.1:9000; } }")
        self.assertNoCode(src, "NG041")

    def test_limit_req_zone_undefined(self):
        src = ("server { listen 80; location / { "
               "limit_req zone=missing burst=10; "
               "return 200 'x'; } }")
        self.assertCode(src, "NG042")

    def test_limit_req_zone_defined(self):
        src = ("http { server_tokens off; "
               "limit_req_zone $binary_remote_addr "
               "zone=known:10m rate=5r/s; "
               "server { listen 80; location / { "
               "limit_req zone=known burst=10; "
               "return 200 'x'; } } }")
        self.assertNoCode(src, "NG042")

    def test_limit_conn_zone_undefined(self):
        src = ("server { listen 80; location / { "
               "limit_conn missing 10; return 200 'x'; } }")
        self.assertCode(src, "NG042")

    def test_limit_conn_zone_defined(self):
        src = ("http { server_tokens off; "
               "limit_conn_zone $binary_remote_addr "
               "zone=known:10m; "
               "server { listen 80; location / { "
               "limit_conn known 10; return 200 'x'; } } }")
        self.assertNoCode(src, "NG042")

    def test_upstream_keepalive_missing(self):
        src = ("upstream backend { server 127.0.0.1:8000; "
               "server 127.0.0.1:8001; }")
        self.assertCode(src, "NG043")

    def test_upstream_keepalive_present(self):
        src = ("upstream backend { server 127.0.0.1:8000; "
               "keepalive 32; }")
        self.assertNoCode(src, "NG043")

    def test_access_log_off(self):
        self.assertCode("access_log off;", "NG045")

    def test_access_log_to_file(self):
        self.assertNoCode("access_log /var/log/nginx/access.log;",
                          "NG045")

    def test_error_log_debug(self):
        self.assertCode("error_log /var/log/nginx/error.log debug;",
                        "NG046")

    def test_error_log_warn(self):
        self.assertNoCode("error_log /var/log/nginx/error.log warn;",
                          "NG046")

    def test_log_format_authorization(self):
        src = "log_format leaky '$remote_addr $http_authorization';"
        self.assertCode(src, "NG047")

    def test_log_format_cookie(self):
        src = "log_format leaky '$remote_addr $http_cookie';"
        self.assertCode(src, "NG047")

    def test_log_format_clean(self):
        src = ("log_format main '$remote_addr - $remote_user "
               "\"$request\" $status $request_time';")
        self.assertNoCode(src, "NG047")


class TestServers(TrapTestCase):
    def test_default_server_missing(self):
        src = ("server { listen 80; server_name a.com; } "
               "server { listen 80; server_name b.com; }")
        self.assertCode(src, "NG048")

    def test_default_server_marked(self):
        src = ("server { listen 80 default_server; "
               "server_name _; return 444; } "
               "server { listen 80; server_name b.com; }")
        self.assertNoCode(src, "NG048")

    def test_single_server_no_default_finding(self):
        src = "server { listen 80; server_name a.com; }"
        self.assertNoCode(src, "NG048")

    def test_different_ports_no_default_finding(self):
        src = ("server { listen 80; server_name a.com; } "
               "server { listen 8080; server_name b.com; }")
        self.assertNoCode(src, "NG048")

    def test_conflicting_server_name(self):
        src = ("server { listen 80; server_name a.com; } "
               "server { listen 80; server_name a.com; }")
        self.assertCode(src, "NG049")

    def test_same_name_different_ports_is_fine(self):
        src = ("server { listen 80; server_name a.com; } "
               "server { listen 443 ssl; server_name a.com; }")
        self.assertNoCode(src, "NG049")

    def test_distinct_server_names(self):
        src = ("server { listen 80; server_name a.com; } "
               "server { listen 80; server_name b.com; }")
        self.assertNoCode(src, "NG049")

    def test_listen_http2_deprecated(self):
        src = "server { listen 443 ssl http2; }"
        self.assertCode(src, "NG050")

    def test_http2_on_directive_is_fine(self):
        src = "server { listen 443 ssl; http2 on; }"
        self.assertNoCode(src, "NG050")


class TestCli(TrapTestCase):
    def test_cli_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "nginx.conf")
            with open(path, "w") as fh:
                fh.write(CLEAN)
            rc, out, _ = run_cli([path])
        self.assertEqual(rc, 0)
        self.assertIn("1 file(s), 0 error(s), 0 warning(s), "
                      "0 info", out)

    def test_cli_warning_exit_one(self):
        rc, out, _ = run_cli(["-"], stdin_text="autoindex on;")
        self.assertEqual(rc, 1)
        self.assertIn("NG034", out)

    def test_cli_info_only_exit_zero(self):
        rc, out, _ = run_cli(["-"],
                             stdin_text="worker_processes 1;")
        self.assertEqual(rc, 0)
        self.assertIn("NG044", out)

    def test_cli_missing_file_exit_two(self):
        rc, _, err = run_cli(["/nonexistent/nginx.conf"])
        self.assertEqual(rc, 2)
        self.assertIn("no such file", err)

    def test_cli_no_paths_is_usage_error(self):
        with self.assertRaises(SystemExit) as caught:
            run_cli([])
        self.assertEqual(caught.exception.code, 2)

    def test_cli_stdin(self):
        rc, out, _ = run_cli(["-"],
                             stdin_text="server { listen 443; }")
        self.assertEqual(rc, 1)
        self.assertIn("<stdin>", out)
        self.assertIn("NG028", out)

    def test_cli_json_format(self):
        rc, out, _ = run_cli(["--format", "json", "-"],
                             stdin_text="autoindex on;")
        data = json.loads(out)
        self.assertEqual(rc, 1)
        self.assertEqual(data["files"], 1)
        self.assertEqual(data["summary"]["warning"], 1)
        self.assertEqual(data["findings"][0]["code"], "NG034")
        self.assertEqual(data["findings"][0]["rule"],
                         "autoindex-on")

    def test_cli_json_flag(self):
        rc, out, _ = run_cli(["--json", "-"],
                             stdin_text="autoindex on;")
        self.assertEqual(json.loads(out)["files"], 1)

    def test_cli_directory_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "a.conf"), "w") as fh:
                fh.write("autoindex on;")
            os.mkdir(os.path.join(tmp, "sub"))
            with open(os.path.join(tmp, "sub", "b.conf"),
                      "w") as fh:
                fh.write("worker_processes 1;")
            with open(os.path.join(tmp, "notes.txt"), "w") as fh:
                fh.write("autoindex on;")
            rc, out, _ = run_cli([tmp])
        self.assertEqual(rc, 1)
        self.assertIn("2 file(s)", out)
        self.assertNotIn("notes.txt", out)

    def test_cli_directory_without_conf_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = run_cli([tmp])
        self.assertEqual(rc, 2)
        self.assertIn("no *.conf files", err)

    def test_cli_multiple_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name in ("a.conf", "b.conf"):
                path = os.path.join(tmp, name)
                with open(path, "w") as fh:
                    fh.write("autoindex on;")
                paths.append(path)
            rc, out, _ = run_cli(paths)
        self.assertEqual(rc, 1)
        self.assertIn("2 file(s), 0 error(s), 2 warning(s)", out)

    def test_cli_min_severity_filters_info(self):
        rc, out, _ = run_cli(
            ["--min-severity", "warning", "-"],
            stdin_text="worker_processes 1;")
        self.assertEqual(rc, 0)
        self.assertNotIn("NG044", out)

    def test_cli_select_by_code(self):
        rc, out, _ = run_cli(
            ["--select", "NG034", "-"],
            stdin_text="autoindex on; worker_processes 1;")
        self.assertEqual(rc, 1)
        self.assertIn("NG034", out)
        self.assertNotIn("NG044", out)

    def test_cli_select_by_slug(self):
        rc, out, _ = run_cli(
            ["--select", "autoindex-on", "-"],
            stdin_text="autoindex on; worker_processes 1;")
        self.assertIn("NG034", out)
        self.assertNotIn("NG044", out)

    def test_cli_ignore(self):
        rc, out, _ = run_cli(
            ["--ignore", "NG034", "-"],
            stdin_text="autoindex on; worker_processes 1;")
        self.assertEqual(rc, 0)
        self.assertNotIn("NG034", out)
        self.assertIn("NG044", out)

    def test_cli_select_and_ignore(self):
        rc, out, _ = run_cli(
            ["--select", "NG034,NG044",
             "--ignore", "worker-processes-one", "-"],
            stdin_text="autoindex on; worker_processes 1;")
        self.assertIn("NG034", out)
        self.assertNotIn("NG044", out)

    def test_cli_unknown_rule_is_usage_error(self):
        with self.assertRaises(SystemExit) as caught:
            run_cli(["--select", "NG999", "-"],
                    stdin_text="autoindex on;")
        self.assertEqual(caught.exception.code, 2)

    def test_cli_list_rules(self):
        rc, out, _ = run_cli(["--list-rules"])
        self.assertEqual(rc, 0)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), len(RULES))
        self.assertIn("NG004 warning "
                      "add-header-inheritance-drop", lines)

    def test_cli_version(self):
        out = io.StringIO()
        with redirect_stdout(out):
            with self.assertRaises(SystemExit) as caught:
                main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("nginx-traps 0.1.0", out.getvalue())

    def test_scan_file_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "site.conf")
            with open(path, "w") as fh:
                fh.write("server { listen 443; }")
            found = scan_file(path)
        self.assertIn("NG028", [f.code for f in found])
        self.assertTrue(all(f.file == path for f in found))


if __name__ == "__main__":
    unittest.main()
