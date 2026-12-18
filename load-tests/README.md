# Load test: token endpoint

A dependency-free script (PowerShell 7 or Windows PowerShell 5.1) that fires client-credentials token requests at a **test** environment and
prints throughput, error rate and latency percentiles. Use a client created for the test and delete it afterwards.

```powershell
./load-tests/token-load.ps1 -BaseUrl https://[TEST_HOST] -ClientId [TEST_CLIENT_ID] -ClientSecret [TEST_CLIENT_SECRET] -Scope [SCOPE] -Concurrency 50 -Seconds 60
```

Before running: raise `Security:AuthRateLimitPerMinute` / `GlobalRateLimitPerMinute` (or allow-list the load generator) on the test environment, otherwise you
measure the rate limiter, which answers 429 quickly. Never run it against production and never put real secrets in shell history; use a throwaway client.
