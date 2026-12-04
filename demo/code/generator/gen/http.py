"""HTTP/1.1 messages. Response bodies are all zeros, so file analysis hashes them but detect-MHR never sees an
executable MIME type (no Team Cymru lookup)."""
HOST = "www.example.com"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
BAD_METHOD = "XYZZY"        # letters only (the analyzer parses it), but not in HTTP::http_methods: one weird per request


def request(method, path):
    return (f"{method} {path} HTTP/1.1\r\nHost: {HOST}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\n"
            f"Connection: keep-alive\r\n\r\n").encode()


def response(body_len):
    return (f"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: application/octet-stream\r\n"
            f"Content-Length: {body_len}\r\nConnection: keep-alive\r\n\r\n").encode() + bytes(body_len)


def transactions(count, body_len, method="GET"):
    """`count` request/response pairs on one connection (count > 1 is HTTP keep-alive)."""
    return [message for index in range(count)
            for message in ((True, request(method, f"/obj/{index}")), (False, response(body_len)))]
