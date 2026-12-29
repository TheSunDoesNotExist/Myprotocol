$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$c = [Console]::In.ReadToEnd() | ConvertFrom-Json
$journal = Join-Path $c.directory 'network.json'
$owner = 'Myownvpn VPN {9D737E89-15D2-4F91-A511-068D704C861D}'
$guid = [guid]'9D737E89-15D2-4F91-A511-068D704C861D'
function Adapter {
    $a = @(Get-NetAdapter -IncludeHidden | Where-Object { [guid]$_.InterfaceGuid -eq $guid })
    if ($a.Count -ne 1) { throw 'owned_adapter_missing' }
    return $a[0]
}
function Save($s) {
    $s | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath ($journal + '.tmp') -Encoding UTF8
    Move-Item -LiteralPath ($journal + '.tmp') -Destination $journal -Force
}
if ($c.action -eq 'cleanup') {
    # Remove only this product's NRPT rule and the route recorded before creation.
    Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $owner } | Remove-DnsClientNrptRule -Force
    if (Test-Path -LiteralPath $journal) {
        $s = Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json
        if ($s.version -ne 1) { throw 'invalid_journal' }
        if ($s.routeCreated) {
            Get-NetRoute -DestinationPrefix $s.prefix -InterfaceIndex $s.index -NextHop $s.nextHop -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
                Remove-NetRoute -Confirm:$false
        }
        $a = @(Get-NetAdapter -IncludeHidden | Where-Object { [guid]$_.InterfaceGuid -eq $guid })
        if ($a.Count -eq 1) {
            Get-NetRoute -InterfaceIndex $a[0].ifIndex -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1') } | Remove-NetRoute -Confirm:$false
            Set-DnsClientServerAddress -InterfaceIndex $a[0].ifIndex -ResetServerAddresses
            Get-NetIPAddress -InterfaceIndex $a[0].ifIndex | Where-Object { $_.PrefixOrigin -eq 'Manual' } | Remove-NetIPAddress -Confirm:$false
        }
        Clear-DnsClientCache
        Remove-Item -LiteralPath $journal
    }
} elseif ($c.action -eq 'prepare') {
    if (Test-Path -LiteralPath $journal) { throw 'recovery_required' }
    $a = Adapter
    $route = @(Find-NetRoute -RemoteIPAddress $c.server | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' })
    if ($route.Count -ne 1) { throw 'no_underlay_route' }
    $r = $route[0]
    $underlay = Get-NetAdapter -IncludeHidden | Where-Object { $_.ifIndex -eq $r.InterfaceIndex }
    # A second VPN's physical carrier would be blocked by the kill switch.
    # Refuse that case before changing routes; never silently disable it.
    if (-not $underlay.HardwareInterface) { throw 'nested_vpn_unsupported' }
    $bits = if (([ipaddress]$c.server).AddressFamily -eq 'InterNetwork') { 32 } else { 128 }
    $prefix = $c.server + '/' + $bits
    $exists = @(Get-NetRoute -DestinationPrefix $prefix -InterfaceIndex $r.InterfaceIndex -NextHop $r.NextHop -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
    $s = @{version=1;prefix=$prefix;index=[int]$r.InterfaceIndex;nextHop=[string]$r.NextHop;routeCreated=($exists.Count -eq 0)}
    Save $s
    if ($s.routeCreated) { New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $s.index -NextHop $s.nextHop -RouteMetric 1 -PolicyStore ActiveStore | Out-Null }
    Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -Dhcp Disabled -NlMtuBytes 1280 -InterfaceMetric 1
    Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -Dhcp Disabled -RouterDiscovery Disabled -DadTransmits 0 -NlMtuBytes 1280 -InterfaceMetric 1
} elseif ($c.action -eq 'activate') {
    if (-not (Test-Path -LiteralPath $journal)) { throw 'prepare_required' }
    $a = Adapter
    if (@(Get-NetIPAddress -IPAddress $c.offer.ipv4 -ErrorAction SilentlyContinue | Where-Object {$_.InterfaceIndex -ne $a.ifIndex}).Count -or
        @(Get-NetIPAddress -IPAddress $c.offer.ipv6 -ErrorAction SilentlyContinue | Where-Object {$_.InterfaceIndex -ne $a.ifIndex}).Count) { throw 'address_conflict' }
    New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $c.offer.ipv4 -PrefixLength 32 -AddressFamily IPv4 | Out-Null
    New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $c.offer.ipv6 -PrefixLength 128 -AddressFamily IPv6 | Out-Null
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @($c.offer.dns)
    Add-DnsClientNrptRule -Namespace '.' -NameServers @($c.offer.dns) -Comment $owner -DisplayName 'Myownvpn VPN DNS' | Out-Null
    foreach ($prefix in @('0.0.0.0/1','128.0.0.0/1','::/1','8000::/1')) {
        New-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix $prefix -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
    }
    $s = Get-Content -LiteralPath $journal -Raw | ConvertFrom-Json
    $server = ($s.prefix -split '/')[0]
    foreach ($ip in @($c.offer.dns) + @($server)) {
        $route = @(Find-NetRoute -RemoteIPAddress $ip | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_NetRoute' })
        $expected = if ($ip -eq $server) { $s.index } else { $a.ifIndex }
        if ($route.Count -ne 1 -or $route[0].InterfaceIndex -ne $expected -or $server -in $c.offer.dns) { throw 'route_mismatch' }
    }
    Clear-DnsClientCache
} else { throw 'invalid_action' }
Write-Output '{"ok":true}'
