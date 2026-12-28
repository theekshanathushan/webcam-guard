# Enable system-wide Ad & Malware Blocking DNS (AdGuard DNS) on active IPv4 adapters.
# Run in an Administrator PowerShell window. Reversible with disable_adblock_dns.ps1.
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit 0
}

$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
if (-not $adapters) {
    Write-Host "No active network adapters found." -ForegroundColor Yellow
    exit 1
}

foreach ($adapter in $adapters) {
    try {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses @('94.140.14.14', '94.140.15.15') -ErrorAction Stop
        Write-Host "AdGuard Ad & Malware Blocking DNS enabled on: $($adapter.Name)" -ForegroundColor Green
    } catch {
        Write-Host "Skipped $($adapter.Name): $($_.Exception.Message)" -ForegroundColor DarkGray
    }
}

Clear-DnsClientCache
Write-Host "Done. Ads, trackers, and known malware domains are now blocked system-wide." -ForegroundColor Green
Write-Host "Run .\disable_adblock_dns.ps1 anytime to revert back to automatic DNS."
