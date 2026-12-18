# Running several instances, and what to expect

The server keeps no per-request state in memory that matters for correctness: sessions, keys (data protection key ring), tokens and
authorizations are in SQL Server, so any number of instances can run behind a load balancer. `/health/ready` is the load-balancer probe.

## What is shared and what is not

| Concern | Without Redis | With `Redis:ConnectionString` |
|---|---|---|
| Rate limits (`Security:GlobalRateLimitPerMinute`, `Security:AuthRateLimitPerMinute`) | Counted **per instance and per client IP**: with N instances the effective limit is N x the configured number | One budget per client IP across all instances (fixed one-minute window, atomic Lua script) |
| Redis unreachable | n/a | The instance keeps serving and counts on its own (limits degrade to per instance, never to "unlimited" and never to "refuse everyone"); `/health/ready` reports **Degraded**, a warning is logged once a minute, metric `identityserver.ratelimit.redis_fallbacks` increases |
| Token pruning | One instance prunes at a time (SQL application lock), in batches of 2,000 every 30 minutes | same |
| Signing keys / data protection | Shared through the database and the configured certificate | same |

Keep `Security:KnownProxies` / `KnownNetworks` correct: the client IP used for limits comes from the forwarded headers, and a wrong
setting lets one caller hide behind many addresses or lumps everybody behind the proxy address into one budget.

Privacy: Redis holds only counters keyed by client IP address and a prefix. An IP address is personal data (Bangladesh Data Protection Act
and the PCI-DSS 3.x/10.x logging scope); the keys expire after about a minute. Use TLS (`ssl=true`) and a password on the Redis connection and
keep it on a private network.

## Capacity: what is and is not claimed

No throughput number is promised. A claim of "10 million requests at one time" is not something a single identity server, or any one site, serves
at one instant (that would be around 200 million requests per second). What the design does give you:

1. **Resource servers validate tokens offline** (signature, audience, expiry) with the published keys - see [resource-server.md](resource-server.md). The
   identity server is then only hit at sign-in, refresh and client-credentials time, which is a tiny fraction of API traffic.
2. **Stateless instances**: add instances behind the balancer for sign-in/refresh capacity; the database is the shared bottleneck, so size it first.
3. **Long token lifetimes are a lever**: client-credentials services that fetch a token per call should cache it until shortly before it expires.

Measure before you promise: [load-tests/README.md](../load-tests/README.md) has a ready script that ramps the token endpoint and reports p95 latency and errors
against **your** hardware. Run it against a production-like environment (never production), with the rate limits raised for the test client IP.

## Metrics and traces

Set `Telemetry:OtlpEndpoint` (for example `http://[COLLECTOR_HOST]:4317`) to export ASP.NET Core request metrics and traces, plus
`identityserver.ratelimit.rejections` (tag `policy`) and `identityserver.ratelimit.redis_fallbacks`. Nothing is exported unless it is set.
Without a collector, `dotnet-counters monitor --counters IdentityServer -p <pid>` shows the same counters.

Alert on: sustained 429s on the `auth` policy (credential stuffing or a misconfigured client), any `redis_fallbacks`, `/health/ready` not Healthy,
5xx rate, and token endpoint p95.
