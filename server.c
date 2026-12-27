#include <asm-generic/socket.h>
#include <limits.h>
#include <linux/limits.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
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
               {".jpg", "image/jpg"},         {".jpeg", "image/jpeg"},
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

// Main Server(TCP) Logic
int main(void) {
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

  if (listen(server, 10) < 0) {
    perror("listen");
    exit(1);
  }

  printf("listening on port :8080\n");
  while (1) {
    int client = accept(server, NULL, NULL);
    if (client < 0) {
      perror("accept");
      exit(1);
    }

    char request[4096] = {0};
    ssize_t n = read(client, request, sizeof(request) - 1);
    if (n <= 0) {
      close(client);
      continue;
    }

    request[n] = '\0';

    char method[8], path[256];
    if (sscanf(request, "%7s %255s", method, path) != 2) {
      close(client);
      continue;
    }

    // Path Traversal & Symlink Bypass Protection
    char root_dir[PATH_MAX];
    if (realpath("www", root_dir) == NULL) {
      perror("realpath www");
      close(client);
      continue;
    }

    if (path[0] != '/') {
      const char *bad_req = "HTTP/1.1 400 Bad Request\r\n"
                            "Content-Length: 11\r\n"
                            "Connection: close\r\n\r\nBad Request";
      write(client, bad_req, strlen(bad_req));
      close(client);
      continue;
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
      write(client, too_long, strlen(too_long));
      close(client);
      continue;
    }

    char resolved_path[PATH_MAX];
    if (realpath(raw_path, resolved_path) == NULL) {
      const char *not_found = "HTTP/1.1 404 Not Found\r\n"
                              "Content-Type: text/html\r\n"
                              "Content-Length: 22\r\n"
                              "Connection: close\r\n\r\n"
                              "<h1>404 Not Found</h1>";
      write(client, not_found, strlen(not_found));
      printf("%s %s (fd %d) -> 404\n", method, path, client);
      close(client);
      continue;
    }

    size_t root_len = strlen(root_dir);
    if (strncmp(resolved_path, root_dir, root_len) != 0 ||
        resolved_path[root_len] != '/') {
      const char *forbidden = "HTTP/1.1 403 Forbidden\r\n"
                              "Content-Length: 9\r\n"
                              "Connection: close\r\n\r\nForbidden";
      write(client, forbidden, strlen(forbidden));
      printf("%s %s (fd %d) -> 403\n", method, path, client);
      close(client);
      continue;
    }

    struct stat st;
    if (stat(resolved_path, &st) < 0 || !S_ISREG(st.st_mode)) {
      const char *forbidden = "HTTP/1.1 403 Forbidden\r\n"
                              "Content-Length: 9\r\n"
                              "Connection: close\r\n\r\nForbidden";
      write(client, forbidden, strlen(forbidden));
      printf("%s %s (fd %d) -> 403\n", method, path, client);
      close(client);
      continue;
    }

    // Finally Read Files :)
    FILE *file = fopen(resolved_path, "rb");

    if (file == NULL) {
      const char *not_found = "HTTP/1.1 404 Not Found\r\n"
                              "Content-Type: text/html\r\n"
                              "Content-Length: 22\r\n"
                              "Connection: close\r\n\r\n"
                              "<h1>404 Not Found</h1>";
      write(client, not_found, strlen(not_found));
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
      write(client, header, strlen(header));

      char file_buf[4096];
      size_t bytes_read;
      while ((bytes_read = fread(file_buf, 1, sizeof(file_buf), file)) > 0) {
        write(client, file_buf, bytes_read);
      }
      fclose(file);
    }

    printf("%s %s (fd %d)\n", method, path, client);
    close(client);
  }

  return 0;
}
