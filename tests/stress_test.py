import socket
import time
from concurrent.futures import ThreadPoolExecutor

HOST = "127.0.0.1"
PORT = 8080


def send_raw(payload: bytes, timeout: float = 3.0) -> str:
    try:
        with socket.create_connection((HOST, PORT), timeout=timeout) as s:
            s.sendall(payload)
            response = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                response += chunk
            return response.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
    except Exception as e:
        return f"ERROR: {e}"


def test_concurrency(total_requests=2000, workers=100):
    print(
        f"[*] Running {total_requests} concurrent GET requests ({workers} threads)..."
    )
    start = time.time()
    payload = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda _: send_raw(payload), range(total_requests)))

    elapsed = time.time() - start
    ok = sum(1 for r in results if "200 OK" in r)
    errors = [r for r in results if "200 OK" not in r]
    print(
        f"    -> Completed in {elapsed:.2f}s ({total_requests / elapsed:.0f} req/sec)"
    )
    print(f"    -> 200 OK: {ok}/{total_requests} | Failed: {len(errors)}")
    if errors:
        print(f"    -> Sample error: {errors[0]}")


def test_security_and_fuzzing():
    print("\n[*] Running security & fuzzing payloads...")
    cases = [
        ("Path Traversal (raw)", b"GET /../../../../etc/passwd HTTP/1.1\r\n\r\n"),
        ("Path Traversal (encoded)", b"GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\n\r\n"),
        (
            "Disallowed Method (POST)",
            b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\ntest",
        ),
        ("HEAD Request", b"HEAD / HTTP/1.1\r\n\r\n"),
        ("Oversized URI (>4096)", b"GET /" + (b"A" * 5000) + b" HTTP/1.1\r\n\r\n"),
        ("Null Byte Injection", b"GET /index.html\x00.txt HTTP/1.1\r\n\r\n"),
        ("Empty / Garbage Bytes", b"\xff\xfe\xfd\x00\r\n\r\n"),
        ("Missing HTTP Version", b"GET /\r\n\r\n"),
    ]

    for name, payload in cases:
        status = send_raw(payload)
        print(f"    -> {name:<26}: {status}")


def test_slowloris(sockets_count=20):
    print(
        f"\n[*] Opening {sockets_count} stalled Slowloris sockets while serving a real user..."
    )
    stalled = []
    for _ in range(sockets_count):
        s = socket.create_connection((HOST, PORT), timeout=2.0)
        s.sendall(b"GET / HTTP/1.1\r\n")  # Incomplete headers, never finishes
        stalled.append(s)

    # Immediately test if a legitimate user gets blocked
    t0 = time.time()
    status = send_raw(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    latency_ms = (time.time() - t0) * 1000
    print(
        f"    -> Legitimate user response under Slowloris: {status} ({latency_ms:.1f} ms)"
    )

    for s in stalled:
        s.close()


if __name__ == "__main__":
    test_concurrency()
    test_security_and_fuzzing()
    test_slowloris()
