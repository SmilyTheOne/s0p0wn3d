/*
 * http.c — Minimal HTTP implementation for s0P0wn3d
 *
 * Server side: parse incoming requests, build responses.
 * Client side: send GET/POST over a TCP socket.
 *
 * This is intentionally minimal — enough for the C2 protocol,
 * not a general-purpose HTTP library.
 */

#include "http.h"
#include "protocol.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* ── Platform socket abstraction ───────────────────────────────────── */

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #pragma comment(lib, "ws2_32.lib")
  typedef SOCKET sock_t;
  #define SOCK_CLOSE closesocket
  #define SOCK_ERR  WSAGetLastError()
#else
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <unistd.h>
  #include <errno.h>
  typedef int sock_t;
  #define SOCK_CLOSE close
  #define SOCK_ERR  errno
#endif

/* ── Request parsing ───────────────────────────────────────────────── */

int http_parse_request(const char *raw, size_t raw_len, http_request_t *out)
{
    (void)raw_len;
    memset(out, 0, sizeof(*out));

    /* Parse request line: METHOD PATH HTTP/1.1 */
    const char *sp1 = strchr(raw, ' ');
    if (!sp1) return -1;

    size_t method_len = (size_t)(sp1 - raw);
    if (method_len >= sizeof(out->method)) return -1;
    memcpy(out->method, raw, method_len);

    const char *path_start = sp1 + 1;
    const char *sp2 = strchr(path_start, ' ');
    if (!sp2) return -1;

    size_t path_len = (size_t)(sp2 - path_start);
    if (path_len >= sizeof(out->path)) return -1;
    memcpy(out->path, path_start, path_len);

    /* Find body (after \r\n\r\n) */
    const char *body_start = strstr(raw, "\r\n\r\n");
    if (body_start) {
        body_start += 4;
        size_t blen = (size_t)(raw + raw_len - body_start);
        if (blen >= sizeof(out->body)) blen = sizeof(out->body) - 1;
        memcpy(out->body, body_start, blen);
        out->body[blen] = '\0';
        out->body_len = blen;
    }

    return 0;
}

/* ── Response building ─────────────────────────────────────────────── */

static const char *status_text(int code)
{
    switch (code) {
        case 200: return "OK";
        case 404: return "Not Found";
        case 500: return "Internal Server Error";
        default:  return "Unknown";
    }
}

size_t http_build_response(char *buf, size_t buf_size,
                           int status,
                           const char *content_type,
                           const char *body)
{
    size_t body_len = strlen(body);
    int n = snprintf(buf, buf_size,
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        status, status_text(status),
        content_type,
        body_len,
        body);
    return (n > 0 && (size_t)n < buf_size) ? (size_t)n : 0;
}

/* ── Client: TCP connect ───────────────────────────────────────────── */

static sock_t tcp_connect(const char *host, int port)
{
    sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == (sock_t)-1) return (sock_t)-1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        SOCK_CLOSE(fd);
        return (sock_t)-1;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        SOCK_CLOSE(fd);
        return (sock_t)-1;
    }
    return fd;
}

/* ── Client: send raw HTTP and read response ───────────────────────── */

static long http_send(const char *host, int port,
                      const char *method, const char *path,
                      const char *body,
                      char *resp_buf, size_t resp_buf_size)
{
    sock_t fd = tcp_connect(host, port);
    if (fd == (sock_t)-1) return -1;

    /* Build and send headers first, then body separately */
    char hdr[512];
    size_t body_len = body ? strlen(body) : 0;
    int n = snprintf(hdr, sizeof(hdr),
        "%s %s HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n",
        method, path,
        host, port,
        body_len);

    if (n < 0 || (size_t)n >= sizeof(hdr)) {
        SOCK_CLOSE(fd);
        return -1;
    }

    /* Send headers */
    if (send(fd, hdr, n, 0) < 0) {
        SOCK_CLOSE(fd);
        return -1;
    }

    /* Send body in chunks */
    if (body && body_len > 0) {
        size_t sent = 0;
        while (sent < body_len) {
            int s = send(fd, body + sent, body_len - sent, 0);
            if (s < 0) { SOCK_CLOSE(fd); return -1; }
            sent += (size_t)s;
        }
    }

    /* Read response */
    size_t total = 0;
    while (total < resp_buf_size - 1) {
        int r = recv(fd, resp_buf + total, resp_buf_size - 1 - total, 0);
        if (r <= 0) break;
        total += (size_t)r;
    }
    resp_buf[total] = '\0';
    SOCK_CLOSE(fd);

    /* Extract body (after \r\n\r\n) */
    char *body_start = strstr(resp_buf, "\r\n\r\n");
    if (body_start) {
        body_start += 4;
        /* Move body to start of resp_buf */
        size_t blen = total - (size_t)(body_start - resp_buf);
        memmove(resp_buf, body_start, blen);
        resp_buf[blen] = '\0';
        return (long)blen;
    }
    return 0;
}

long http_get(const char *host, int port, const char *path,
              char *resp_buf, size_t resp_buf_size)
{
    return http_send(host, port, "GET", path, NULL, resp_buf, resp_buf_size);
}

long http_post(const char *host, int port, const char *path,
               const char *body,
               char *resp_buf, size_t resp_buf_size)
{
    return http_send(host, port, "POST", path, body, resp_buf, resp_buf_size);
}