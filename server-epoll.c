#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_EVENTS 1024
#define MAX_CONNS 4096
#define READ_BUF_SIZE 4096
#define WRITE_BUF_SIZE 8192
#define READ_IDLE_TIMEOUT_SEC 5
#define WRITE_IDLE_TIMEOUT_SEC 60

typedef enum { STATE_READING, STATE_WRITING } ConnState;

typedef struct {
  int fd;
  int slot;
  uint64_t id;
  bool closing;
  ConnState state;
  time_t last_active;

  char read_buf[READ_BUF_SIZE];
  size_t read_len;

  char header_buf[1024];
  size_t header_len;
  size_t header_sent;

  FILE *file;
  char file_buf[WRITE_BUF_SIZE];
  size_t file_buf_len;
  size_t file_buf_sent;
} Client;

typedef struct {
  int slot;
  uint64_t id;
} EventKey;

static EventKey server_key = {.slot = -1, .id = 0};
static Client *active_clients[MAX_CONNS];
static EventKey event_keys[MAX_CONNS];
static int free_slots[MAX_CONNS];
static int free_top = 0;
static int active_count = 0;
static uint64_t next_client_id = 1;

static void init_slot_pool(void) {
  free_top = 0;
  for (int i = MAX_CONNS - 1; i >= 0; i--) {
    free_slots[free_top++] = i;
    active_clients[i] = NULL;
    event_keys[i].slot = i;
    event_keys[i].id = 0;
  }
}

static int alloc_client_slot(Client *c) {
  if (free_top <= 0)
    return -1;
  int slot = free_slots[--free_top];
  c->slot = slot;
  c->id = next_client_id++;
  c->closing = false;
  active_clients[slot] = c;
  event_keys[slot].slot = slot;
  event_keys[slot].id = c->id;
  active_count++;
  return 0;
}

static Client *lookup_client(const EventKey *key) {
  if (!key || key == &server_key || key->slot < 0 || key->slot >= MAX_CONNS) {
    return NULL;
  }
  Client *c = active_clients[key->slot];
  if (!c || c->closing || c->id != key->id)
    return NULL;
  return c;
}

static void close_client_file(Client *c) {
  if (!c)
    return;
  if (c->file) {
    fclose(c->file);
    c->file = NULL;
  }
  c->file_buf_len = 0;
  c->file_buf_sent = 0;
}

static int hex_val(unsigned char c) {
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F')
    return 10 + (c - 'A');
  return -1;
}

// Strips ?query / #fragment and decodes %XX with strict bounds and
// path-separator checks.
static bool normalize_target(const char *raw_target, char *out, size_t out_sz) {
  if (!raw_target || !out || out_sz == 0) {
    return false;
  }

  size_t o = 0;
  for (size_t i = 0; raw_target[i] != '\0'; i++) {
    unsigned char ch = (unsigned char)raw_target[i];
    if (ch == '?' || ch == '#') {
      break;
    }
    if (ch < 0x20 || ch == 0x7f) {
      return false;
    }
    if (ch == '%') {
      if (raw_target[i + 1] == '\0' || raw_target[i + 2] == '\0') {
        return false;
      }
      int hi = hex_val((unsigned char)raw_target[i + 1]);
      int lo = hex_val((unsigned char)raw_target[i + 2]);
      if (hi < 0 || lo < 0) {
        return false;
      }
      unsigned char decoded = (unsigned char)((hi << 4) | lo);
      if (decoded == '\0' || decoded == '/' || decoded == '\\' ||
          decoded < 0x20 || decoded == 0x7f) {
        return false;
      }
      ch = decoded;
      i += 2;
    }
    if (o + 1 >= out_sz) {
      return false;
    }
    out[o++] = (char)ch;
  }
  out[o] = '\0';
  return true;
}

const char *content_type(const char *filename) {
  const char *dot = strrchr(filename, '.');
  if (dot == NULL) {
    return "application/octet-stream";
  }

  struct {
    const char *ext;
    const char *mime;
  } types[] = {{".html", "text/html"},        {".htm", "text/html"},
               {".css", "text/css"},          {".js", "application/javascript"},
               {".json", "application/json"}, {".png", "image/png"},
               {".jpg", "image/jpeg"},        {".jpeg", "image/jpeg"},
               {".gif", "image/gif"},         {".svg", "image/svg+xml"},
               {".ico", "image/x-icon"},      {".webp", "image/webp"},
               {".pdf", "application/pdf"},   {".txt", "text/plain"}};

  size_t count = sizeof(types) / sizeof(types[0]);
  for (size_t i = 0; i < count; i++) {
    if (strcmp(dot, types[i].ext) == 0) {
      return types[i].mime;
    }
  }
  return "application/octet-stream";
}

int set_nonblocking(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if (flags < 0)
    return -1;
  return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

void close_client(int epfd, Client *c) {
  if (!c || c->closing)
    return;
  c->closing = true;

  int slot = c->slot;
  if (slot >= 0 && slot < MAX_CONNS && active_clients[slot] == c) {
    active_clients[slot] = NULL;
    event_keys[slot].id = 0;
    free_slots[free_top++] = slot;
    active_count--;
  }

  if (c->fd >= 0) {
    epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
  }
  close_client_file(c);
  if (c->fd >= 0) {
    close(c->fd);
    c->fd = -1;
  }
  free(c);
}

static bool set_response_buf(Client *c, const char *status_line,
                             const char *extra_headers, const char *mime,
                             const char *body) {
  close_client_file(c);

  size_t body_len = body ? strlen(body) : 0;
  const char *resolved_mime = mime ? mime : "text/plain";
  int n = snprintf(c->header_buf, sizeof(c->header_buf),
                   "%s\r\n"
                   "%s"
                   "Content-Type: %s\r\n"
                   "Content-Length: %zu\r\n"
                   "Connection: close\r\n\r\n"
                   "%s",
                   status_line, extra_headers ? extra_headers : "",
                   resolved_mime, body_len, body ? body : "");

  if (n < 0 || (size_t)n >= sizeof(c->header_buf)) {
    const char *fallback = "HTTP/1.1 500 Internal Server Error\r\n"
                           "Content-Type: text/plain\r\n"
                           "Content-Length: 21\r\n"
                           "Connection: close\r\n\r\n"
                           "Internal Server Error";
    size_t flen = strlen(fallback);
    memcpy(c->header_buf, fallback, flen);
    c->header_len = flen;
    c->header_sent = 0;
    c->state = STATE_WRITING;
    return false;
  }

  c->header_len = (size_t)n;
  c->header_sent = 0;
  c->state = STATE_WRITING;
  return true;
}

void set_simple_response(Client *c, const char *status_line, const char *body) {
  set_response_buf(c, status_line, NULL, "text/plain", body);
}

void prepare_response(Client *c) {
  if (memchr(c->read_buf, '\0', c->read_len) != NULL) {
    set_simple_response(c, "HTTP/1.1 400 Bad Request", "Bad Request");
    return;
  }

  c->read_buf[c->read_len] = '\0';

  char method[8], raw_target[512];
  if (sscanf(c->read_buf, "%7s %511s", method, raw_target) != 2) {
    set_simple_response(c, "HTTP/1.1 400 Bad Request", "Bad Request");
    return;
  }

  bool is_head = (strcmp(method, "HEAD") == 0);
  if (strcmp(method, "GET") != 0 && !is_head) {
    set_response_buf(c, "HTTP/1.1 405 Method Not Allowed",
                     "Allow: GET, HEAD\r\n", "text/plain",
                     "Method Not Allowed");
    return;
  }

  char path[512];
  if (!normalize_target(raw_target, path, sizeof(path)) || path[0] != '/') {
    set_simple_response(c, "HTTP/1.1 400 Bad Request", "Bad Request");
    return;
  }

  char root_dir[PATH_MAX];
  if (realpath("www", root_dir) == NULL) {
    set_simple_response(c, "HTTP/1.1 500 Internal Server Error",
                        "Server Error");
    return;
  }

  char raw_path[PATH_MAX];
  int written;
  if (strcmp(path, "/") == 0) {
    written = snprintf(raw_path, sizeof(raw_path), "%s/index.html", root_dir);
  } else {
    written = snprintf(raw_path, sizeof(raw_path), "%s%s", root_dir, path);
  }

  if (written < 0 || (size_t)written >= sizeof(raw_path)) {
    set_simple_response(c, "HTTP/1.1 414 URI Too Long", "URI Too Long");
    return;
  }

  char resolved_path[PATH_MAX];
  if (realpath(raw_path, resolved_path) == NULL) {
    set_response_buf(c, "HTTP/1.1 404 Not Found", NULL, "text/html",
                     "<h1>404 Not Found</h1>");
    return;
  }

  size_t root_len = strlen(root_dir);
  if (strncmp(resolved_path, root_dir, root_len) != 0 ||
      resolved_path[root_len] != '/') {
    set_simple_response(c, "HTTP/1.1 403 Forbidden", "Forbidden");
    return;
  }

  struct stat st;
  if (stat(resolved_path, &st) < 0 || !S_ISREG(st.st_mode)) {
    set_simple_response(c, "HTTP/1.1 403 Forbidden", "Forbidden");
    return;
  }

  FILE *file = fopen(resolved_path, "rb");
  if (!file) {
    set_response_buf(c, "HTTP/1.1 404 Not Found", NULL, "text/html",
                     "<h1>404 Not Found</h1>");
    return;
  }

  int hn = snprintf(c->header_buf, sizeof(c->header_buf),
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: %s\r\n"
                    "Content-Length: %lld\r\n"
                    "Connection: close\r\n\r\n",
                    content_type(resolved_path), (long long)st.st_size);
  if (hn < 0 || (size_t)hn >= sizeof(c->header_buf)) {
    fclose(file);
    set_simple_response(c, "HTTP/1.1 500 Internal Server Error",
                        "Header Too Large");
    return;
  }

  close_client_file(c);
  c->header_len = (size_t)hn;
  c->header_sent = 0;

  if (is_head) {
    fclose(file);
    c->file = NULL;
  } else {
    c->file = file;
  }
  c->state = STATE_WRITING;
}

void handle_read(int epfd, Client *c) {
  c->last_active = time(NULL);

  while (c->read_len < READ_BUF_SIZE - 1) {
    ssize_t n = read(c->fd, c->read_buf + c->read_len,
                     (READ_BUF_SIZE - 1) - c->read_len);
    if (n > 0) {
      c->read_len += (size_t)n;
      c->read_buf[c->read_len] = '\0';

      if (strstr(c->read_buf, "\r\n\r\n") != NULL) {
        prepare_response(c);
        struct epoll_event ev = {.events = EPOLLOUT,
                                 .data.ptr = &event_keys[c->slot]};
        if (epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev) < 0) {
          close_client(epfd, c);
        }
        return;
      }
    } else if (n == 0) {
      close_client(epfd, c);
      return;
    } else {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        return;
      }
      if (errno == EINTR)
        continue;
      close_client(epfd, c);
      return;
    }
  }

  set_simple_response(c, "HTTP/1.1 431 Request Header Fields Too Large",
                      "Headers Too Large");
  struct epoll_event ev = {.events = EPOLLOUT,
                           .data.ptr = &event_keys[c->slot]};
  if (epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev) < 0) {
    close_client(epfd, c);
  }
}

void handle_write(int epfd, Client *c) {
  while (c->header_sent < c->header_len) {
    ssize_t n = write(c->fd, c->header_buf + c->header_sent,
                      c->header_len - c->header_sent);
    if (n > 0) {
      c->header_sent += (size_t)n;
      c->last_active = time(NULL);
    } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return;
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      close_client(epfd, c);
      return;
    }
  }

  while (c->file != NULL) {
    if (c->file_buf_sent == c->file_buf_len) {
      c->file_buf_len = fread(c->file_buf, 1, sizeof(c->file_buf), c->file);
      c->file_buf_sent = 0;
      if (ferror(c->file)) {
        close_client(epfd, c);
        return;
      }
      if (c->file_buf_len == 0) {
        break;
      }
    }

    while (c->file_buf_sent < c->file_buf_len) {
      ssize_t n = write(c->fd, c->file_buf + c->file_buf_sent,
                        c->file_buf_len - c->file_buf_sent);
      if (n > 0) {
        c->file_buf_sent += (size_t)n;
        c->last_active = time(NULL);
      } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return;
      } else if (n < 0 && errno == EINTR) {
        continue;
      } else {
        close_client(epfd, c);
        return;
      }
    }
  }

  close_client(epfd, c);
}

void sweep_idle_clients(int epfd) {
  time_t now = time(NULL);
  for (int i = 0; i < MAX_CONNS; i++) {
    Client *c = active_clients[i];
    if (c == NULL || c->closing)
      continue;

    time_t limit = (c->state == STATE_READING) ? READ_IDLE_TIMEOUT_SEC
                                               : WRITE_IDLE_TIMEOUT_SEC;
    if ((now - c->last_active) >= limit) {
      close_client(epfd, c);
    }
  }
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  init_slot_pool();

  int server = socket(AF_INET, SOCK_STREAM, 0);
  if (server < 0) {
    perror("socket");
    exit(1);
  }

  int yes = 1;
  if (setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes)) < 0) {
    perror("setsockopt");
    close(server);
    exit(1);
  }

  struct sockaddr_in addr = {0};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = INADDR_ANY;
  addr.sin_port = htons(8080);

  if (bind(server, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
    perror("bind");
    close(server);
    exit(1);
  }

  if (listen(server, SOMAXCONN) < 0) {
    perror("listen");
    close(server);
    exit(1);
  }

  if (set_nonblocking(server) < 0) {
    perror("set_nonblocking server");
    close(server);
    exit(1);
  }

  int epfd = epoll_create1(0);
  if (epfd < 0) {
    perror("epoll_create1");
    close(server);
    exit(1);
  }

  struct epoll_event ev = {.events = EPOLLIN, .data.ptr = &server_key};
  if (epoll_ctl(epfd, EPOLL_CTL_ADD, server, &ev) < 0) {
    perror("epoll_ctl ADD server");
    close(epfd);
    close(server);
    exit(1);
  }

  printf("epoll server listening on port :8080\n");

  struct epoll_event events[MAX_EVENTS];
  time_t last_sweep = time(NULL);

  while (1) {
    int nfds = epoll_wait(epfd, events, MAX_EVENTS, 1000);
    if (nfds < 0) {
      if (errno == EINTR)
        continue;
      perror("epoll_wait");
      break;
    }

    for (int i = 0; i < nfds; i++) {
      EventKey *key = (EventKey *)events[i].data.ptr;
      if (key == &server_key) {
        while (1) {
          int client_fd = accept(server, NULL, NULL);
          if (client_fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
              break;
            if (errno == EINTR || errno == ECONNABORTED)
              continue;
            if (errno == EMFILE || errno == ENFILE) {
              perror("accept fd limit");
              break;
            }
            perror("accept");
            break;
          }

          if (active_count >= MAX_CONNS || set_nonblocking(client_fd) < 0) {
            close(client_fd);
            continue;
          }

          Client *c = calloc(1, sizeof(Client));
          if (!c) {
            close(client_fd);
            continue;
          }

          c->fd = client_fd;
          c->slot = -1;
          c->state = STATE_READING;
          c->last_active = time(NULL);

          if (alloc_client_slot(c) < 0) {
            close(client_fd);
            free(c);
            continue;
          }

          struct epoll_event cev = {.events = EPOLLIN,
                                    .data.ptr = &event_keys[c->slot]};
          if (epoll_ctl(epfd, EPOLL_CTL_ADD, client_fd, &cev) < 0) {
            close_client(epfd, c);
          }
        }
      } else {
        Client *c = lookup_client(key);
        if (!c)
          continue;

        if (events[i].events & (EPOLLERR | EPOLLHUP)) {
          close_client(epfd, c);
        } else if (events[i].events & EPOLLIN) {
          handle_read(epfd, c);
        } else if (events[i].events & EPOLLOUT) {
          handle_write(epfd, c);
        }
      }
    }

    if (time(NULL) - last_sweep >= 1) {
      sweep_idle_clients(epfd);
      last_sweep = time(NULL);
    }
  }

  close(epfd);
  close(server);
  return 0;
}
