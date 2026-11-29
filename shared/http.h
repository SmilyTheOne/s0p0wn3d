/*
 * http.h — Minimal HTTP helpers for s0P0wn3d
 *
 * Provides just enough HTTP to implement the beacon and the server.
 * No external dependencies beyond libc.
 */

#ifndef S0P0WN3D_HTTP_H
#define S0P0WN3D_HTTP_H

#include <stddef.h>

/* ── Request parsing (server side) ─────────────────────────────────── */

typedef struct {
    char method[8];       /* "GET", "POST" */
    char path[256];       /* "/ping", "/result" */
    char body[8192];      /* request body (for POST) */
    size_t body_len;
} http_request_t;

/* Parse a raw HTTP request buffer. Returns 0 on success, -1 on error. */
int http_parse_request(const char *raw, size_t raw_len, http_request_t *out);

/* ── Response building (server side) ───────────────────────────────── */

/*
 * Build an HTTP/1.1 response.
 * status: 200, 404, etc.
 * content_type: "application/json", "text/plain", etc.
 * body: response payload.
 * Returns the total length written to buf.
 */
size_t http_build_response(char *buf, size_t buf_size,
                           int status,
                           const char *content_type,
                           const char *body);

/* ── Client helpers (agent side) ───────────────────────────────────── */

/*
 * Send an HTTP GET request. Returns the response body in resp_buf.
 * host, port: server address.
 * path: e.g. "/ping"
 * resp_buf: caller-allocated buffer.
 * Returns body length, or -1 on error.
 */
long http_get(const char *host, int port, const char *path,
              char *resp_buf, size_t resp_buf_size);

/*
 * Send an HTTP POST request with a JSON body.
 * Returns the response body length, or -1 on error.
 */
long http_post(const char *host, int port, const char *path,
               const char *body,
               char *resp_buf, size_t resp_buf_size);

#endif /* S0P0WN3D_HTTP_H */