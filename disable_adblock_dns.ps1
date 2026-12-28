# Revert active IPv4 network adapters back to automatic (DHCP) DNS.
# Run in an Administrator PowerShell window.
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit 0
}

$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
foreach ($adapter in $adapters) {
    try {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses -ErrorAction Stop
        Write-Host "Reset DNS to automatic on: $($adapter.Name)" -ForegroundColor Green
    } catch {
        Write-Host "Skipped $($adapter.Name): $($_.Exception.Message)" -ForegroundColor DarkGray
    }
}

Clear-DnsClientCache
Write-Host "Done. Automatic DNS restored." -ForegroundColor Green
