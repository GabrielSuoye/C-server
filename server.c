#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

// MIME Handling block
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

ssize_t write_all(int fd, const void *buf, size_t count) {
  size_t total_written = 0;
  const char *ptr = (const char *)buf;

  while (total_written < count) {
    ssize_t n = write(fd, ptr + total_written, count - total_written);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) {
        continue;
      }
      return -1;
    }
    total_written += (size_t)n;
  }
  return (ssize_t)total_written;
}

void *handle_client(void *arg) {
  int client = *(int *)arg;
  free(arg);

  // 5 seconds timeout on reads to prevent Slowloris stalls
  struct timeval tv;
  tv.tv_sec = 5;
  tv.tv_usec = 0;
  setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  char request[4096] = {0};
  ssize_t n = read(client, request, sizeof(request) - 1);
  if (n <= 0) {
    close(client);
    return NULL;
  }
  request[n] = '\0';

  // Reject embedded null bytes
  if (memchr(request, '\0', (size_t)n) != NULL) {
    const char *bad_req = "HTTP/1.1 400 Bad Request\r\n"
                          "Content-Length: 11\r\n"
                          "Connection: close\r\n\r\nBad Request";
    write_all(client, bad_req, strlen(bad_req));
    close(client);
    return NULL;
  }

  // Reject headers/URIs that exceed the 4096-byte buffer
  if ((size_t)n == sizeof(request) - 1 && strstr(request, "\r\n\r\n") == NULL) {
    const char *too_large = "HTTP/1.1 431 Request Header Fields Too Large\r\n"
                            "Content-Length: 17\r\n"
                            "Connection: close\r\n\r\nHeaders Too Large";
    write_all(client, too_large, strlen(too_large));
    close(client);
    return NULL;
  }

  char method[8], path[256];
  if (sscanf(request, "%7s %255s", method, path) != 2) {
    close(client);
    return NULL;
  }

  int is_head = (strcmp(method, "HEAD") == 0);
  if (strcmp(method, "GET") != 0 && !is_head) {
    const char *not_allowed = "HTTP/1.1 405 Method Not Allowed\r\n"
                              "Allow: GET, HEAD\r\n"
                              "Content-Length: 18\r\n"
                              "Connection: close\r\n\r\nMethod Not Allowed";
    write_all(client, not_allowed, strlen(not_allowed));
    printf("%s %s (fd %d) -> 405\n", method, path, client);
    close(client);
    return NULL;
  }

  // Path Traversal & Symlink Bypass Protection
  char root_dir[PATH_MAX];
  if (realpath("www", root_dir) == NULL) {
    perror("realpath www");
    close(client);
    return NULL;
  }

  if (path[0] != '/') {
    const char *bad_req = "HTTP/1.1 400 Bad Request\r\n"
                          "Content-Length: 11\r\n"
                          "Connection: close\r\n\r\nBad Request";
    write_all(client, bad_req, strlen(bad_req));
    close(client);
    return NULL;
  }

  char raw_path[PATH_MAX];
  int written;
  if (strcmp(path, "/") == 0) {
    written = snprintf(raw_path, sizeof(raw_path), "%s/index.html", root_dir);
  } else {
    written = snprintf(raw_path, sizeof(raw_path), "%s%s", root_dir, path);
  }

  if (written < 0 || (size_t)written >= sizeof(raw_path)) {
    const char *too_long = "HTTP/1.1 414 URI Too Long\r\n"
                           "Content-Length: 12\r\n"
                           "Connection: close\r\n\r\nURI Too Long";
    write_all(client, too_long, strlen(too_long));
    close(client);
    return NULL;
  }

  char resolved_path[PATH_MAX];
  if (realpath(raw_path, resolved_path) == NULL) {
    const char *not_found = "HTTP/1.1 404 Not Found\r\n"
                            "Content-Type: text/html\r\n"
                            "Content-Length: 22\r\n"
                            "Connection: close\r\n\r\n"
                            "<h1>404 Not Found</h1>";
    write_all(client, not_found, strlen(not_found));
    printf("%s %s (fd %d) -> 404\n", method, path, client);
    close(client);
    return NULL;
  }

  size_t root_len = strlen(root_dir);
  if (strncmp(resolved_path, root_dir, root_len) != 0 ||
      resolved_path[root_len] != '/') {
    const char *forbidden = "HTTP/1.1 403 Forbidden\r\n"
                            "Content-Length: 9\r\n"
                            "Connection: close\r\n\r\nForbidden";
    write_all(client, forbidden, strlen(forbidden));
    printf("%s %s (fd %d) -> 403\n", method, path, client);
    close(client);
    return NULL;
  }

  struct stat st;
  if (stat(resolved_path, &st) < 0 || !S_ISREG(st.st_mode)) {
    const char *forbidden = "HTTP/1.1 403 Forbidden\r\n"
                            "Content-Length: 9\r\n"
                            "Connection: close\r\n\r\nForbidden";
    write_all(client, forbidden, strlen(forbidden));
    printf("%s %s (fd %d) -> 403\n", method, path, client);
    close(client);
    return NULL;
  }

  // Finally Read Files :)
  FILE *file = fopen(resolved_path, "rb");

  if (file == NULL) {
    const char *not_found = "HTTP/1.1 404 Not Found\r\n"
                            "Content-Type: text/html\r\n"
                            "Content-Length: 22\r\n"
                            "Connection: close\r\n\r\n"
                            "<h1>404 Not Found</h1>";
    write_all(client, not_found, strlen(not_found));
  } else {
    fseek(file, 0, SEEK_END);
    long filesize = ftell(file);
    rewind(file);

    char header[512];
    snprintf(header, sizeof(header),
             "HTTP/1.1 200 OK\r\n"
             "Content-Type: %s\r\n"
             "Content-Length: %ld\r\n"
             "Connection: close\r\n\r\n",
             content_type(resolved_path), filesize);
    write_all(client, header, strlen(header));

    if (!is_head) {
      char file_buf[4096];
      size_t bytes_read;
      while ((bytes_read = fread(file_buf, 1, sizeof(file_buf), file)) > 0) {
        if (write_all(client, file_buf, bytes_read) < 0) {
          break;
        }
      }
    }
    fclose(file);
  }

  printf("%s %s (fd %d)\n", method, path, client);
  close(client);
  return NULL;
}

// Main Server(TCP) Logic
int main(void) {
  signal(SIGPIPE, SIG_IGN);

  int server = socket(AF_INET, SOCK_STREAM, 0);
  if (server < 0) {
    perror("socket");
    exit(1);
  }

  struct sockaddr_in address;
  memset(&address, 0, sizeof(address));
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = INADDR_ANY;
  address.sin_port = htons(8080);

  int yes = 1;
  setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

  if (bind(server, (struct sockaddr *)&address, sizeof(address)) < 0) {
    perror("bind");
    exit(1);
  }

  if (listen(server, 128) < 0) {
    perror("listen");
    exit(1);
  }

  printf("listening on port :8080\n");
  while (1) {
    int client = accept(server, NULL, NULL);
    if (client < 0) {
      perror("accept");
      continue;
    }

    int *client_ptr = malloc(sizeof(int));
    if (client_ptr == NULL) {
      perror("malloc");
      close(client);
      continue;
    }
    *client_ptr = client;

    pthread_t tid;
    if (pthread_create(&tid, NULL, handle_client, client_ptr)) {
      perror("pthread_create");
      free(client_ptr);
      close(client);
      continue;
    }
    pthread_detach(tid);
  }
  return 0;
}
