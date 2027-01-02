# Shared by the cache-class locations in nginx.conf, which set the cache zone,
# the lifetimes and any rewrites.
if ($host_allowed = 0) {
  return 403;
}

proxy_pass $upstream_scheme://$upstream_host$upstream_rest;
proxy_http_version 1.1;
proxy_set_header Connection "";
proxy_set_header Host $upstream_host;
# one cached copy per URL and rewritable bodies: no gzip, and Vary is ignored below
proxy_set_header Accept-Encoding "";
proxy_ssl_server_name on;
proxy_ssl_name $upstream_host;
proxy_ssl_verify on;
proxy_ssl_verify_depth 3;
proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;

# Send redirects back through the cache (host form); a target that is not in
# the allowlist then gets a 403.
proxy_redirect ~^https?://([^/]+)/(.*)$ https://cache.0b.au/$1/$2;
proxy_redirect ~^/(.*)$ https://cache.0b.au/$upstream_host/$1;

proxy_cache_key $cache_key;
proxy_cache_revalidate on;
proxy_cache_lock on;
# Stale serving (proxy_cache_use_stale, background update) is set per server
# and per location in nginx.conf: index classes must not serve an expired copy.

# Upstream caching headers (and cookies) would otherwise keep big binaries out
# of the cache; the lifetimes come from proxy_cache_valid.
proxy_ignore_headers Cache-Control Expires Set-Cookie Vary X-Accel-Expires;
proxy_hide_header Set-Cookie;

proxy_buffering on;
# GitHub redirect responses carry large headers (signed URLs)
proxy_buffer_size 16k;
proxy_buffers 8 16k;
proxy_busy_buffers_size 32k;
proxy_connect_timeout 10s;
proxy_send_timeout 300s;
proxy_read_timeout 300s;
