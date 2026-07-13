[CmdletBinding()]
param(
    [string]$Root = "D:\Universidad\Proyectos\simplewall killer\local-nuget"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }

if (-not (Test-Path $Root)) { New-Item -ItemType Directory -Path $Root | Out-Null }
$Root = Resolve-Path $Root
$FlatBase = "https://api.nuget.org/v3-flatcontainer"

function Get-Bytes($url) {
    $lastErr = $null
    foreach ($attempt in 1..2) {
        try {
            $req = [System.Net.HttpWebRequest]::Create($url)
            $req.Timeout = 20000
            $req.ReadWriteTimeout = 15000
            $req.UserAgent = "NetGuardDownloader/1.0"
            $resp = $req.GetResponse()
            $ms = New-Object System.IO.MemoryStream
            $buf = New-Object byte[] 8192
            $stream = $resp.GetResponseStream()
            while ($true) {
                $read = $stream.Read($buf, 0, $buf.Length)
                if ($read -le 0) { break }
                $ms.Write($buf, 0, $read)
            }
            $resp.Close()
            return $ms.ToArray()
        } catch { $lastErr = $_ ; Start-Sleep -Seconds 1; continue }
    }
    throw $lastErr
}

function Get-Text($url) { [System.Text.Encoding]::UTF8.GetString((Get-Bytes $url)) }

function Invoke-WithRetry($scriptBlock, $max=100) {
    $attempt = 0
    while ($true) {
        $attempt++
        try { return & $scriptBlock }
        catch {
            if ($attempt -ge $max) { throw }
            Write-Host "    retry ($attempt): $($_.Exception.Message)"
            Start-Sleep -Seconds 2
        }
    }
}

function Get-LatestVersion($id) {
    $url = "$FlatBase/$($id.ToLowerInvariant())/index.json"
    $text = Invoke-WithRetry { Get-Text $url }
    $data = $text | ConvertFrom-Json
    $data.versions | Select-Object -Last 1
}

function Get-Dependencies($id, $version) {
    $nupkgUrl = "$FlatBase/$($id.ToLowerInvariant())/$version/$($id.ToLowerInvariant()).$version.nupkg"
    $local = Join-Path $Root "$($id.ToLowerInvariant()).$version.nupkg"
    if (-not (Test-Path $local)) {
        Write-Host "  download $id $version"
        $bytes = Invoke-WithRetry { Get-Bytes $nupkgUrl }
        [System.IO.File]::WriteAllBytes($local, $bytes)
    }
    $deps = @()
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($local)
    try {
        $entry = $zip.Entries | Where-Object { $_.FullName -like "*.nuspec" } | Select-Object -First 1
        if ($entry) {
            $sr = New-Object System.IO.StreamReader($entry.Open())
            [xml]$nuspec = $sr.ReadToEnd()
            $sr.Close()
            $ns = New-Object Xml.XmlNamespaceManager($nuspec.NameTable)
            $ns.AddNamespace("n", "http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd")
            $groups = $nuspec.SelectNodes("//n:dependencies/n:group", $ns)
            if ($groups.Count -eq 0) { $groups = $nuspec.SelectNodes("//n:dependencies", $ns) }
            foreach ($g in $groups) {
                foreach ($d in $g.SelectNodes("n:dependency", $ns)) {
                    $deps += [PSCustomObject]@{ Id = $d.GetAttribute("id"); Range = $d.GetAttribute("version") }
                }
            }
        }
    } finally { $zip.Dispose() }
    $deps
}

function Resolve-Version($id, $range) {
    if (-not $range) { return Invoke-WithRetry { Get-LatestVersion $id } }
    if ($range -match '^\s*\[\s*([0-9][0-9A-Za-z.\-]*)\s*\]\s*$') { return $Matches[1] }
    if ($range -match '^\s*([0-9][0-9A-Za-z.\-]*)\s*$') { return $Matches[1] }
    return Invoke-WithRetry { Get-LatestVersion $id }
}

$queue = [System.Collections.Generic.Queue[object]]::new()
$processed = @{}
$queue.Enqueue(@{Id="WPF-UI"; Version="4.3.0"})
$queue.Enqueue(@{Id="Microsoft.Diagnostics.Tracing.TraceEvent"; Version=$null})
$queue.Enqueue(@{Id="Microsoft.CSharp"; Version=$null})
$queue.Enqueue(@{Id="System.Drawing.Common"; Version="10.0.9"})
$queue.Enqueue(@{Id="Microsoft.NETCore.App.Runtime.win-x64"; Version="10.0.9"})
$queue.Enqueue(@{Id="Microsoft.WindowsDesktop.App.Runtime.win-x64"; Version="10.0.9"})
$queue.Enqueue(@{Id="Microsoft.NETCore.App.Host.win-x64"; Version="10.0.9"})
$queue.Enqueue(@{Id="Microsoft.NET.ILLink.Tasks"; Version=$null})

while ($queue.Count -gt 0) {
    $item = $queue.Dequeue()
    $id = $item.Id
    $ver = $item.Version
    if (-not $ver) { $ver = Invoke-WithRetry { Get-LatestVersion $id } }
    $key = "$id|$ver"
    if ($processed.ContainsKey($key)) { continue }
    $processed[$key] = $true
    try { $deps = Get-Dependencies $id $ver }
    catch { Write-Warning "Failed $id $ver : $_"; continue }
    foreach ($d in $deps) {
        $dver = Resolve-Version $d.Id $d.Range
        $queue.Enqueue(@{Id=$d.Id; Version=$dver})
    }
}

Write-Host "Total packages downloaded: $($processed.Count)"
Get-ChildItem $Root -Filter *.nupkg | Select-Object Name
