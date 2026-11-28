# Synthetic sample: an ordinary nightly log-archive job. Fictional paths.
$src = "D:\Logs"
$dst = "E:\Archive\Logs_$(Get-Date -Format yyyyMMdd).zip"
Compress-Archive -Path $src -DestinationPath $dst
schtasks /create /tn "NightlyLogArchive" /tr "powershell -File C:\Scripts\backup_logs.ps1" /sc daily /st 02:00
Write-Output "Archived $src to $dst"
