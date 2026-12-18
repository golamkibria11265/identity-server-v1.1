param(
    [Parameter(Mandatory)] [string] $BaseUrl,
    [Parameter(Mandatory)] [string] $ClientId,
    [Parameter(Mandatory)] [string] $ClientSecret,
    [string] $Scope = "",
    [int] $Concurrency = 20,
    [int] $Seconds = 30
)

$ErrorActionPreference = "Stop"
$deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
$body = "grant_type=client_credentials&client_id=$([uri]::EscapeDataString($ClientId))&client_secret=$([uri]::EscapeDataString($ClientSecret))"
if ($Scope) { $body += "&scope=$([uri]::EscapeDataString($Scope))" }

$worker = {
    param($url, $body, $deadline)
    Add-Type -AssemblyName System.Net.Http
    $client = [System.Net.Http.HttpClient]::new()
    $results = [System.Collections.Generic.List[object]]::new()
    while ([DateTime]::UtcNow -lt $deadline) {
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $content = [System.Net.Http.StringContent]::new($body, [Text.Encoding]::UTF8, "application/x-www-form-urlencoded")
            $status = [int]($client.PostAsync("$url/connect/token", $content).GetAwaiter().GetResult().StatusCode)
        } catch { $status = 0 }
        $results.Add([pscustomobject]@{ Ms = $watch.Elapsed.TotalMilliseconds; Status = $status })
    }
    $results
}

$jobs = 1..$Concurrency | ForEach-Object { Start-Job -ScriptBlock $worker -ArgumentList $BaseUrl.TrimEnd('/'), $body, $deadline }
$all = $jobs | Wait-Job | Receive-Job
$jobs | Remove-Job

$total = $all.Count
if ($total -eq 0) { Write-Error "No requests completed."; exit 1 }
$sorted = $all.Ms | Sort-Object
function Pct($p) { $sorted[[Math]::Min($sorted.Count - 1, [int][Math]::Floor($p * $sorted.Count))] }
$ok = ($all | Where-Object Status -eq 200).Count
$limited = ($all | Where-Object Status -eq 429).Count

"Requests:   $total in $Seconds s  ($([Math]::Round($total / $Seconds, 1)) req/s)"
"Succeeded:  $ok   Rate-limited (429): $limited   Other failures: $($total - $ok - $limited)"
"Latency ms: p50=$([Math]::Round((Pct 0.50),1))  p95=$([Math]::Round((Pct 0.95),1))  p99=$([Math]::Round((Pct 0.99),1))  max=$([Math]::Round($sorted[-1],1))"
