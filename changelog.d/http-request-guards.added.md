- **The HTTP server checks Host and Origin, and the upload routes can be switched off
  (M-Pineapple).** A server on loopback with anonymous access could be reached from a web
  page in two ways: DNS rebinding (the page's own name resolved to 127.0.0.1, so the
  browser treated the server as same-origin) and cross-site "simple" requests such as a
  multipart upload, which need no CORS preflight. `MCP_HTTP_ALLOWED_HOSTS` (default
  `127.0.0.1,localhost,::1`, ports ignored, `*` to turn off) now feeds Starlette's
  `TrustedHostMiddleware`. A request whose `Origin` header is present and not in
  `MCP_CORS_ORIGINS` gets 403 (`MCP_HTTP_ORIGIN_GUARD=false` to turn off). Requests with no
  `Origin`, such as scripts and server-to-server clients, are unaffected.
  `MCP_DOCUMENTS_ENABLED=false` leaves the documents routes out, and
  `MCP_HTTP_KEYED_PATHS` lists path prefixes that need the API key even with anonymous
  access on. A deployment reached through another host name must add it to
  `MCP_HTTP_ALLOWED_HOSTS`.
