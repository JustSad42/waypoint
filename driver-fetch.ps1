# Downloads Mullvad's signed driver (see third-party/split-tunnel/NOTICE.txt) and refuses anything but that exact file.
$ErrorActionPreference = 'Stop'
$url = 'https://raw.githubusercontent.com/mullvad/mullvadvpn-app-binaries/5b6f46cde692acb77ee74b37b9fd3f1678c45a52/x86_64-pc-windows-msvc/split-tunnel/mullvad-split-tunnel.sys'
$want = '10cf25bbcfe51fd663a1fec88a98e9b858f3a579589bb2ec496b66e4fdd1b201'
New-Item -ItemType Directory -Force "$PSScriptRoot\driver" | Out-Null
$file = "$PSScriptRoot\driver\mullvad-split-tunnel.sys"
Invoke-WebRequest $url -OutFile $file
if ((Get-FileHash $file -Algorithm SHA256).Hash.ToLower() -ne $want) { Remove-Item $file; throw 'The driver download does not match the expected file.' }
