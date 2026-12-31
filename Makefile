CC = gcc
CFLAGS = -Wall -Wextra -O2 -pthread
SANFLAGS = -Wall -Wextra -g -O1 -fsanitize=address,undefined -pthread

all: server

server: server.c
				$(CC) $(CFLAGS) server.c -o server

asan: server.c
				$(CC) $(SANFLAGS) server.c -o server_asan

clean:
				rm -f server server_asan
