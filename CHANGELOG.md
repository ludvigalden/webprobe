# Changelog

## es

### 0.2.0 (2026-11-24)

Hostname mapping and TLS fronts in run

run in webprobe-core takes mapHost, resolving exact hostnames to loopback inside
the run, and tlsHost, fronting those hostnames with run-scoped TLS; they pass
--map-host and --tls-host, which webprobe 0.2.0 adds.

#### Added

- Map exact hostnames to loopback with the mapHost option
- Front a mapped hostname with run-scoped TLS using tlsHost

### 0.1.0 (2026-11-15)

Baseline of the TypeScript packages

The webprobe-core and webprobe-vitest workspace packages, installed from this
repository's git tags, before their first tagged release. Nothing was published;
this record marks where relmap adoption starts.

## webprobe

### 0.2.0 (2026-11-24)

Hostname mapping, TLS fronts, cgroup v1 hosts

run maps exact hostnames to loopback with --map-host and fronts them with
run-scoped TLS with --tls-host, webprobe runs on hosts that mount cgroup v1, the
static server serves on IPv4-only hosts, and --version presents relmap's
version.

#### Added

- Map exact hostnames to loopback with --map-host
- Front a mapped hostname with run-scoped TLS using --tls-host
- Run on hosts that mount cgroup v1, with kernel limits kept

#### Changed

- Present relmap's version of webprobe in --version
- Drop the removed generator task from the protocol file headers

#### Fixed

- Serve on IPv4 alone where a host has no IPv6 loopback

### 0.1.0 (2026-11-15)

Baseline of the webprobe command line

webprobe runs KDL probe documents against a leased browser. This pre-1.0
baseline marks where relmap adoption starts; nothing was published.
