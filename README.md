# ProxyEnv Matrix

**See which proxy environment variables each HTTP client on your machine actually obeys, and which it silently ignores.**

`HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY`, `https_proxy`, `ALL_PROXY` and `NO_PROXY` look like one shared convention, but every client implements them differently:

- curl, wget and git ignore the uppercase `HTTP_PROXY` (curl deliberately, because `HTTP_PROXY` can be set by a CGI server from a request header), while Python's urllib reads it.
- Node's built-in `fetch` ignores proxy environment variables unless `NODE_USE_ENV_PROXY=1` is set.
- Go's `net/http` never proxies loopback destinations, so a local test can make it look like Go ignores the proxy.
- `NO_PROXY` syntax differs: `*.example.com` wildcards, leading dots, CIDR ranges and even the uppercase `NO_PROXY` name are honored by some clients and ignored by others.
- When `HTTP_PROXY` and `http_proxy` disagree, clients pick different winners.

The usual result is a tool that quietly goes direct while everything else uses the proxy. ProxyEnv Matrix measures this instead of guessing: it launches the clients installed on your machine against local test proxies and records where each request really went.

**Live demo:** https://crz0614.github.io/proxyenv-matrix/

## Quickstart

Requires Python 3.8+ and no third-party packages. Optional: `openssl` for the HTTPS cases.

```bash
git clone https://github.com/crz0614/proxyenv-matrix
cd proxyenv-matrix

python3 proxyenv_matrix.py              # terminal matrix
python3 -m proxyenv_matrix --json       # full JSON report
python3 proxyenv_matrix.py --html report.html

# or install the command
pip install .
proxyenv-matrix --json > report.json
```

Options:

| Flag | Meaning |
| --- | --- |
| `--json` | print the full report as JSON |
| `--html PATH` | write a self-contained HTML report |
| `--clients LIST` | comma-separated client ids, e.g. `curl,git,node-fetch` |
| `--timeout SEC` | per-probe timeout (default 15) |
| `--external-host HOST` | non-loopback hostname for environment-variable cases (default `example.test`) |
| `--list-clients` | show which clients were detected |
| `--no-color` | disable ANSI colors |

## What gets tested

Clients (missing ones are marked `SKIP`, never crash the run): `curl`, `wget`, `git ls-remote`, Python `urllib`, `requests`, `httpx`, Node built-in `fetch` (default and with `NODE_USE_ENV_PROXY=1`), Go `net/http`, Ruby `Net::HTTP`, PHP (curl extension or streams), `npm`, `pip`.

Environment-variable cases: `HTTP_PROXY`, `http_proxy`, `HTTPS_PROXY` on an `http://` URL, `ALL_PROXY`, `all_proxy`, a mixed-case conflict (`HTTP_PROXY` pointing at proxy A, `http_proxy` at proxy B), both spellings with the same value, and the same set for `https://` URLs through CONNECT.

`NO_PROXY` cases, with both proxy spellings set: baseline without `NO_PROXY`, `localhost`, `127.0.0.1`, leading dot `.localhost`, wildcard `*.localhost`, a subdomain `probe.localhost`, `*`, CIDR `127.0.0.0/8`, lowercase `no_proxy`, plus HTTPS variants.

Results:

- `PROXY`: a local test proxy received the request (absolute-form HTTP request or `CONNECT` tunnel).
- `DIRECT`: the client bypassed the proxy. For loopback destinations the local target server witnessed the direct hit. A trailing `*` in the tables below marks an inferred DIRECT (see caveats).
- `ERROR`: neither the proxy nor the target saw the request.
- `SKIP`: the client is not installed or cannot run.

## Real output from a Linux machine

Generated 2026-12-28 23:49 (UTC+8) with curl 8.14.1, GNU Wget 1.25.0, git 2.47.3, Python 3.13.5, requests 2.34.2, Node v24.24.0, go1.27.3 and npm 11.21.2. httpx, Ruby, PHP and pip were not available and are `SKIP`. Full files: [`examples/benchmark-linux.txt`](examples/benchmark-linux.txt), [`examples/benchmark-linux.json`](examples/benchmark-linux.json), [`examples/report.html`](examples/report.html).

Legend: `P` = PROXY, `D` = DIRECT, `S` = SKIP, `*` = DIRECT inferred because the proxy was not contacted.

### Proxy environment variables

| client | HTTP_PROXY | http_proxy | HTTPS_PROXY on http:// | ALL_PROXY | all_proxy | HTTP_PROXY=A vs http_proxy=B | HTTP_PROXY=http_proxy (same) | HTTPS_PROXY | https_proxy | http_proxy on https:// | ALL_PROXY on https:// | HTTPS_PROXY=A vs https_proxy=B | HTTPS_PROXY=https_proxy (same) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| curl | D* | P | D* | P | P | P (lower) | P | P | P | D* | P | P (lower) | P |
| wget | D* | P | D* | D* | D* | P (lower) | P | D* | P | D* | D* | P (lower) | P |
| git ls-remote | D* | P | D* | P | P | P (lower) | P | P | P | D* | P | P (lower) | P |
| Python urllib | P | P | D* | D* | D* | P (lower) | P | P | P | D* | D* | P (lower) | P |
| Python requests | P | P | D* | P | P | P (lower) | P | P | P | D* | P | P (lower) | P |
| Python httpx | S | S | S | S | S | S | S | S | S | S | S | S | S |
| Node fetch (default) | D* | D* | D* | D* | D* | D* | D* | D* | D* | D* | D* | D* | D* |
| Node fetch (NODE_USE_ENV_PROXY=1) | P | P | D* | D* | D* | P (lower) | P | P | P | P | D* | P (lower) | P |
| Go net/http | P | P | D* | D* | D* | P (upper) | P | P | P | D* | D* | P (upper) | P |
| Ruby Net::HTTP | S | S | S | S | S | S | S | S | S | S | S | S | S |
| PHP curl/streams | S | S | S | S | S | S | S | S | S | S | S | S | S |
| npm | P | P | P | D* | D* | P (upper) | P | P | P | D* | D* | P (lower) | P |
| pip | S | S | S | S | S | S | S | S | S | S | S | S | S |

### NO_PROXY rules

| client | no NO_PROXY (localhost) | NO_PROXY=localhost | no NO_PROXY (127.0.0.1) | NO_PROXY=127.0.0.1 | NO_PROXY=.localhost (host localhost) | NO_PROXY=*.localhost (host localhost) | no NO_PROXY (probe.localhost) | NO_PROXY=.localhost (host probe.localhost) | NO_PROXY=*.localhost (host probe.localhost) | NO_PROXY=localhost (host probe.localhost) | NO_PROXY=* | NO_PROXY=127.0.0.0/8 | no_proxy=localhost (lowercase name) | no NO_PROXY (https 127.0.0.1) | NO_PROXY=127.0.0.0/8 (https) | NO_PROXY=* (https) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| curl | P | D | P | D | D | P | P | D | P | D | D | D | D | P | D | D |
| wget | P | P | P | P | P | P | P | P | P | P | P | P | D | P | P | P |
| git ls-remote | P | D | P | D | D | P | P | D | P | D | D | D | D | P | D | D |
| Python urllib | P | D | P | D | D | P | P | D* | P | D* | D | P | D | P | P | D |
| Python requests | P | D | P | D | D | P | P | D* | P | D* | D | D | D | P | D | D |
| Python httpx | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S |
| Node fetch (default) | D | D | D | D | D | D | D* | D* | D* | D* | D | D | D | D | D | D |
| Node fetch (NODE_USE_ENV_PROXY=1) | P | D | P | D | D | D | P | D* | D* | D* | D | P | D | P | P | D |
| Go net/http | D | D | D | D | D | D | P | D* | D* | D* | D | D | D | D | D | D |
| Ruby Net::HTTP | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S |
| PHP curl/streams | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S |
| npm | P | D | P | D | D | P | P | D* | P | D* | P | P | D | P | P | P |
| pip | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S | S |

Highlights from this run:

- curl, wget and git ignored uppercase `HTTP_PROXY`; Python urllib, requests, Go and npm obeyed it.
- wget ignored `ALL_PROXY`, uppercase `HTTPS_PROXY`, and uppercase `NO_PROXY`, but obeyed lowercase `no_proxy`.
- Node's default `fetch` went direct in every case; with `NODE_USE_ENV_PROXY=1` it used the proxy, and it also sent `http://` requests through a `CONNECT` tunnel.
- Go proxied `example.test` and `probe.localhost` but never `localhost` or `127.0.0.1`.
- In the mixed-case conflict, Go preferred uppercase; npm preferred uppercase for `http://` and lowercase for `https://`; the others preferred lowercase.
- `NO_PROXY=*.localhost` was ignored by curl, git, urllib, requests and npm. `NO_PROXY=*` was ignored by npm. CIDR `127.0.0.0/8` was ignored by urllib, Node and npm.

Suggested configuration printed by the tool for this machine:

```bash
# Same value in both spellings: some clients read only one of them.
export HTTP_PROXY=http://PROXY_HOST:PROXY_PORT
export http_proxy=http://PROXY_HOST:PROXY_PORT
export HTTPS_PROXY=http://PROXY_HOST:PROXY_PORT
export https_proxy=http://PROXY_HOST:PROXY_PORT
# Plain names and IPs; avoid '*.' wildcards and CIDR unless every client honored them.
export NO_PROXY=localhost,127.0.0.1,::1
export no_proxy=localhost,127.0.0.1,::1
# Node's built-in fetch and the env-proxy flag (Node 22.21+/24+).
export NODE_USE_ENV_PROXY=1
```

## How it works

```
                 +-----------------------+
  client  -----> | proxy A  127.0.0.1:0  | --relay (marker header)--> +------------------------+
  process        | proxy B  127.0.0.1:0  | --CONNECT splice--------> | HTTP target  127.0.0.1:0 |
  (clean env     +-----------------------+                           | HTTPS target 127.0.0.1:0|
   + one case)   --------------------------------------------------> +------------------------+
                                   direct connection = silent bypass
```

1. Two forward proxies and two target servers (plain HTTP and HTTPS with a throwaway self-signed certificate) bind `127.0.0.1` on port `0`, so they never collide with anything. Targets also listen on `::1` so `localhost` works over IPv6.
2. Every client runs as a subprocess with all proxy variables removed, plus exactly the variables of one test case. Probes run one at a time.
3. The proxies record absolute-form requests and `CONNECT` tunnels. Loopback HTTP requests are relayed to the target with a secret marker header, and loopback `CONNECT` tunnels are spliced through, so relayed traffic is never counted as a direct hit. Tunnels to non-loopback hosts are refused, so the test proxies never forward traffic off the machine.
4. All servers are shut down and their ports released at the end of the run.
5. The universal config generator reads the measured matrix and prints `export` lines for bash/zsh and PowerShell, plus warnings for the quirks found on that machine.

## Caveats

- Environment-variable cases use a non-loopback hostname (`example.test` by default), because Go never proxies loopback addresses. If the client does not use the proxy, it tries to connect to whatever address that name resolves to. The proxy was not contacted, so the result is reported as DIRECT and marked as inferred. The test proxies themselves never connect to that host.
- `probe.localhost` is used for subdomain `NO_PROXY` rules. On machines where `*.localhost` resolves to loopback, the local target witnesses direct hits. On the machine above it resolved to a non-loopback address, so those DIRECT results are inferred.
- Results describe the versions installed on the machine that ran the tool. Other versions can behave differently.
- `pip` is only probed when `python -m pip` works for the interpreter running ProxyEnv Matrix.

## Web viewer

The [GitHub Pages site](https://crz0614.github.io/proxyenv-matrix/) shows the real benchmark above, filters it by client, test group, variable/rule and result, opens the evidence for any cell, loads your own `--json` report (file or pasted text, processed only in your browser), and includes a Universal Proxy Env Builder that generates proxy settings for the tools you select and warns about incompatible ones.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT © 2026 Vesper Chen

---

Need a custom developer tool, automation, or integration? Contact Vesper Chen at [chenruozhu0614@gmail.com](mailto:chenruozhu0614@gmail.com).
