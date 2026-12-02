[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CaseId,
    [Parameter(Mandatory=$true)][string]$Operator,
    [string]$OutputRoot = "$PSScriptRoot\Acquisizioni",
    [string[]]$Extensions = @('.pdf','.epub','.mobi','.azw','.azw3','.djvu','.cbz','.cbr'),
    [switch]$FullScan,
    [switch]$IncludeNetwork,
    [switch]$NoFileHash
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'
$ToolVersion = '1.1.0'
$SessionId = [guid]::NewGuid().ToString()
$StartUtc = [DateTime]::UtcNow
$SafeCase = ($CaseId -replace '[^A-Za-z0-9._-]','_')
$SessionDir = Join-Path $OutputRoot ("{0}_{1}_{2}" -f $SafeCase,$StartUtc.ToString('yyyyMMddTHHmmssZ'),$SessionId.Substring(0,8))
$DataDir = Join-Path $SessionDir 'data'
$RawDir = Join-Path $SessionDir 'raw'
$null = New-Item -ItemType Directory -Path $DataDir,$RawDir -Force
$LogPath = Join-Path $SessionDir 'activity.log'
$ErrorsPath = Join-Path $SessionDir 'errors.log'

function Write-Audit {
    param([string]$Level,[string]$Operation,[string]$Detail)
    $clean = $Detail -replace "`r|`n",' '
    $line = '{0}`t{1}`t{2}`t{3}' -f [DateTime]::UtcNow.ToString('o'),$Level,$Operation,$clean
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
}

function Invoke-Recorded {
    param([string]$Name,[string]$Command,[scriptblock]$Action)
    Write-Audit 'INFO' $Name ("START | " + $Command)
    try {
        $result = & $Action
        Write-Audit 'INFO' $Name 'END | success'
        return $result
    } catch {
        $msg = $_.Exception.Message
        Write-Audit 'ERROR' $Name ("END | " + $msg)
        Add-Content -LiteralPath $ErrorsPath -Value ("{0}`t{1}`t{2}" -f [DateTime]::UtcNow.ToString('o'),$Name,$msg) -Encoding UTF8
        return @()
    }
}

function Test-ReadablePath {
    param([string]$LiteralPath,[string]$Context='PathCheck')
    try {
        return (Test-Path -LiteralPath $LiteralPath -ErrorAction Stop)
    } catch {
        Write-Audit 'WARN' $Context ("SKIPPED | path=$LiteralPath | " + $_.Exception.Message)
        return $false
    }
}

function Export-Data {
    param([object[]]$InputObject,[string]$BaseName)
    $items = @($InputObject)
    $items | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $DataDir "$BaseName.json") -Encoding UTF8
    if ($items.Count -gt 0) {
        $items | Export-Csv -LiteralPath (Join-Path $DataDir "$BaseName.csv") -NoTypeInformation -Encoding UTF8
    } else {
        'No records' | Set-Content -LiteralPath (Join-Path $DataDir "$BaseName.csv") -Encoding UTF8
    }
    Write-Audit 'INFO' 'Export-Data' ("$BaseName | records=" + $items.Count)
}

function Get-FileRecord {
    param([System.IO.FileInfo]$File,[string]$Source,[bool]$HashFile)
    $sha = $null
    $hashError = $null
    if ($HashFile) {
        try { $sha = (Get-FileHash -LiteralPath $File.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
        catch { $hashError = $_.Exception.Message }
    }
    [pscustomobject]@{
        Source=$Source; FullName=$File.FullName; Extension=$File.Extension.ToLowerInvariant()
        Length=$File.Length; CreationTimeUtc=$File.CreationTimeUtc.ToString('o')
        LastWriteTimeUtc=$File.LastWriteTimeUtc.ToString('o'); LastAccessTimeUtc=$File.LastAccessTimeUtc.ToString('o')
        Attributes=$File.Attributes.ToString(); SHA256=$sha; HashError=$hashError
    }
}

Write-Audit 'INFO' 'Session' ("START | version=$ToolVersion | case=$CaseId | operator=$Operator | session=$SessionId")

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$scriptHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
$computerSystem = Invoke-Recorded 'Computer-System' 'Get-CimInstance Win32_ComputerSystem' {
    Get-CimInstance Win32_ComputerSystem | Select-Object Name,Manufacturer,Model,SystemType,Domain,Workgroup,PartOfDomain,DomainRole,UserName,TotalPhysicalMemory
}
$bios = Invoke-Recorded 'BIOS' 'Get-CimInstance Win32_BIOS' {
    Get-CimInstance Win32_BIOS | Select-Object Manufacturer,Name,SerialNumber,SMBIOSBIOSVersion,Version,ReleaseDate
}
$baseBoard = Invoke-Recorded 'BaseBoard' 'Get-CimInstance Win32_BaseBoard' {
    Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer,Product,SerialNumber,Version,Tag
}
$computerProduct = Invoke-Recorded 'Computer-Product' 'Get-CimInstance Win32_ComputerSystemProduct' {
    Get-CimInstance Win32_ComputerSystemProduct | Select-Object Vendor,Name,Version,IdentifyingNumber,UUID,SKUNumber
}
$machineGuid = try { (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid } catch { $null }
$windowsProductId = try { (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name ProductId -ErrorAction Stop).ProductId } catch { $null }
$userSid = $identity.User.Value
$localMachineSids = @(Invoke-Recorded 'Local-Machine-SID' 'Get-CimInstance Win32_UserAccount -Filter LocalAccount=True' {
    Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | ForEach-Object {
        if ($_.SID -match '^(S-1-5-21-(?:\d+-){2}\d+)-\d+$') { $Matches[1] }
    } | Sort-Object -Unique
})
$fqdn = try { [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName } catch { $env:COMPUTERNAME }
$domainSecureChannel = $null
if ($computerSystem.PartOfDomain) {
    $domainSecureChannel = Invoke-Recorded 'Domain-Secure-Channel' 'Test-ComputerSecureChannel' {
        Test-ComputerSecureChannel -ErrorAction Stop
    }
}
$system = [pscustomobject]@{
    Tool='WinForensicTriage'; ToolVersion=$ToolVersion; ToolScriptSHA256=$scriptHash
    CaseId=$CaseId; Operator=$Operator; SessionId=$SessionId; StartUtc=$StartUtc.ToString('o')
    ComputerName=$env:COMPUTERNAME; FQDN=$fqdn; User=$identity.Name; UserSID=$userSid; IsAdministrator=$isAdmin
    Manufacturer=$computerSystem.Manufacturer; Model=$computerSystem.Model; SystemType=$computerSystem.SystemType
    BIOSSerialNumber=$bios.SerialNumber; BIOSVersion=$bios.SMBIOSBIOSVersion
    BaseBoardProduct=$baseBoard.Product; BaseBoardSerialNumber=$baseBoard.SerialNumber
    HardwareUUID=$computerProduct.UUID; IdentifyingNumber=$computerProduct.IdentifyingNumber
    MachineGuid=$machineGuid; WindowsProductId=$windowsProductId; LocalMachineSID=($localMachineSids -join ';')
    Domain=$computerSystem.Domain; Workgroup=$computerSystem.Workgroup; PartOfDomain=$computerSystem.PartOfDomain
    DomainRole=$computerSystem.DomainRole; DomainSecureChannel=$domainSecureChannel
    PowerShellVersion=$PSVersionTable.PSVersion.ToString(); PSEdition=$PSVersionTable.PSEdition
    OS=(Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture)
    TimeZone=(Get-TimeZone | Select-Object Id,DisplayName,BaseUtcOffset)
    FullScan=[bool]$FullScan; IncludeNetwork=[bool]$IncludeNetwork; HashCandidateFiles=(-not [bool]$NoFileHash)
    Extensions=($Extensions -join ',')
}
Export-Data @($system) 'system_session'
Export-Data @($computerSystem) 'computer_system'
Export-Data @($bios) 'bios'
Export-Data @($baseBoard) 'baseboard'
Export-Data @($computerProduct) 'computer_system_product'

$networkAdapters = Invoke-Recorded 'Network-Adapters' 'Get-NetAdapter -IncludeHidden' {
    Get-NetAdapter -IncludeHidden | Select-Object Name,InterfaceDescription,InterfaceIndex,MacAddress,Status,LinkSpeed,MediaType,PhysicalMediaType,DriverInformation,DriverFileName,DriverVersion,PnPDeviceID,ConnectorPresent,Virtual
}
Export-Data $networkAdapters 'network_adapters'

$ipAddresses = Invoke-Recorded 'IP-Addresses' 'Get-NetIPAddress' {
    Get-NetIPAddress | Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,IPAddress,PrefixLength,PrefixOrigin,SuffixOrigin,AddressState,SkipAsSource,PolicyStore
}
Export-Data $ipAddresses 'ip_addresses'

$ipConfiguration = Invoke-Recorded 'IP-Configuration' 'Get-CimInstance Win32_NetworkAdapterConfiguration -Filter IPEnabled=True' {
    Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Select-Object Description,SettingID,MACAddress,DHCPEnabled,DHCPServer,DNSDomain,DNSDomainSuffixSearchOrder,DNSServerSearchOrder,DefaultIPGateway,IPAddress,IPSubnet,WINSPrimaryServer,WINSSecondaryServer
}
Export-Data $ipConfiguration 'ip_configuration'

$defaultRoutes = Invoke-Recorded 'Default-Routes' 'Get-NetRoute -DestinationPrefix 0.0.0.0/0,::/0' {
    Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0') | Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,DestinationPrefix,NextHop,RouteMetric,State,PolicyStore
}
Export-Data $defaultRoutes 'default_routes'

$dnsServers = Invoke-Recorded 'DNS-Servers' 'Get-DnsClientServerAddress' {
    Get-DnsClientServerAddress | Select-Object InterfaceAlias,InterfaceIndex,AddressFamily,ServerAddresses
}
Export-Data $dnsServers 'dns_servers'

$networkProfiles = Invoke-Recorded 'Network-Profiles' 'Get-NetConnectionProfile' {
    Get-NetConnectionProfile | Select-Object Name,InterfaceAlias,InterfaceIndex,NetworkCategory,IPv4Connectivity,IPv6Connectivity
}
Export-Data $networkProfiles 'network_profiles'

$disks = Invoke-Recorded 'Get-Disk' 'Get-Disk | Select Number,FriendlyName,SerialNumber,BusType,...' {
    Get-Disk | Select-Object Number,FriendlyName,SerialNumber,UniqueId,BusType,PartitionStyle,OperationalStatus,HealthStatus,Size,IsBoot,IsSystem,IsOffline,IsReadOnly
}
Export-Data $disks 'disks'

$volumes = Invoke-Recorded 'Get-Volume' 'Get-Volume | Select DriveLetter,FileSystemLabel,...' {
    Get-Volume | Select-Object DriveLetter,FileSystemLabel,FileSystem,DriveType,HealthStatus,OperationalStatus,Size,SizeRemaining,Path,UniqueId
}
Export-Data $volumes 'volumes'

$partitions = Invoke-Recorded 'Get-Partition' 'Get-Partition | Select DiskNumber,PartitionNumber,...' {
    Get-Partition | Select-Object DiskNumber,PartitionNumber,DriveLetter,Type,Size,Offset,IsActive,IsBoot,IsHidden,IsReadOnly,AccessPaths,Guid
}
Export-Data $partitions 'partitions'

$physical = Invoke-Recorded 'Win32_DiskDrive' 'Get-CimInstance Win32_DiskDrive' {
    Get-CimInstance Win32_DiskDrive | Select-Object Index,Model,SerialNumber,InterfaceType,MediaType,PNPDeviceID,Size,Status
}
Export-Data $physical 'physical_disks'

$logical = Invoke-Recorded 'Win32_LogicalDisk' 'Get-CimInstance Win32_LogicalDisk' {
    Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID,DriveType,ProviderName,VolumeName,VolumeSerialNumber,FileSystem,Size,FreeSpace
}
Export-Data $logical 'logical_disks'

$pnp = Invoke-Recorded 'PnP-DiskDrive' 'Get-PnpDevice -Class DiskDrive' {
    Get-PnpDevice -Class DiskDrive | Select-Object Status,Class,FriendlyName,InstanceId,Problem,Present
}
Export-Data $pnp 'pnp_diskdrives'

$shares = Invoke-Recorded 'Network-Mappings' 'Get-SmbMapping; Get-PSDrive -PSProvider FileSystem' {
    $a = @(Get-SmbMapping -ErrorAction SilentlyContinue | Select-Object LocalPath,RemotePath,Status,Persistent)
    $b = @(Get-PSDrive -PSProvider FileSystem | Select-Object Name,Root,DisplayRoot,Description)
    @($a + $b)
}
Export-Data $shares 'network_and_psdrives'

foreach ($key in @('HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR','HKLM\SYSTEM\MountedDevices','HKCU\Network','HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2')) {
    $name = ($key -replace '[^A-Za-z0-9]','_')
    Write-Audit 'INFO' 'RegistryExport' ("START | reg.exe query $key /s")
    & reg.exe query $key /s 2>&1 | Out-File -LiteralPath (Join-Path $RawDir "$name.txt") -Encoding utf8
    Write-Audit 'INFO' 'RegistryExport' ("END | key=$key | exitcode=$LASTEXITCODE")
}

$recentRecords = New-Object System.Collections.Generic.List[object]
$profiles = Invoke-Recorded 'User-Profiles' 'Get-CimInstance Win32_UserProfile | Where LocalPath' {
    Get-CimInstance Win32_UserProfile | Where-Object {
        $_.LocalPath -and -not $_.Special -and (Test-ReadablePath -LiteralPath $_.LocalPath -Context 'UserProfile')
    }
}
foreach ($profile in $profiles) {
    $recent = Join-Path $profile.LocalPath 'AppData\Roaming\Microsoft\Windows\Recent'
    if (-not (Test-ReadablePath -LiteralPath $recent -Context 'RecentPath')) { continue }
    Write-Audit 'INFO' 'RecentFiles' ("START | Get-ChildItem -LiteralPath '$recent' -Recurse -Force")
    Get-ChildItem -LiteralPath $recent -File -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $target = $null; $arguments = $null; $working = $null; $resolveError = $null
        if ($_.Extension -ieq '.lnk') {
            try {
                $shell = New-Object -ComObject WScript.Shell
                $shortcut = $shell.CreateShortcut($_.FullName)
                $target=$shortcut.TargetPath; $arguments=$shortcut.Arguments; $working=$shortcut.WorkingDirectory
            } catch { $resolveError=$_.Exception.Message }
        }
        $recentRecords.Add([pscustomobject]@{
            Profile=$profile.LocalPath; Artifact=$_.FullName; ArtifactLength=$_.Length
            ArtifactCreationUtc=$_.CreationTimeUtc.ToString('o'); ArtifactLastWriteUtc=$_.LastWriteTimeUtc.ToString('o')
            ArtifactSHA256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            TargetPath=$target; Arguments=$arguments; WorkingDirectory=$working; ResolveError=$resolveError
        })
    }
    Write-Audit 'INFO' 'RecentFiles' ("END | profile=" + $profile.LocalPath)
}
Export-Data $recentRecords 'recent_artifacts'

$candidateRecords = New-Object System.Collections.Generic.List[object]
$normalizedExt = @($Extensions | ForEach-Object { if ($_.StartsWith('.')) { $_.ToLowerInvariant() } else { '.' + $_.ToLowerInvariant() } })
$roots = @(Get-CimInstance Win32_LogicalDisk | Where-Object {
    $_.DriveType -in @(2,3) -or ($IncludeNetwork -and $_.DriveType -eq 4)
} | Select-Object -ExpandProperty DeviceID)

if ($FullScan) {
    foreach ($root in $roots) {
        $scanRoot = "$root\"
        Write-Audit 'INFO' 'CandidateScan' ("START | recursive metadata scan root=$scanRoot | extensions=" + ($normalizedExt -join ','))
        Get-ChildItem -LiteralPath $scanRoot -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
            $normalizedExt -contains $_.Extension.ToLowerInvariant()
        } | ForEach-Object { $candidateRecords.Add((Get-FileRecord $_ 'FullScan' (-not [bool]$NoFileHash))) }
        Write-Audit 'INFO' 'CandidateScan' ("END | root=$scanRoot")
    }
} else {
    $candidatePaths = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $recentRecords) {
        if ($r.TargetPath -and (Test-ReadablePath -LiteralPath $r.TargetPath -Context 'RecentTarget')) { $null=$candidatePaths.Add($r.TargetPath) }
    }
    foreach ($profile in $profiles) {
        foreach ($folder in @('Desktop','Documents','Downloads')) {
            $path=Join-Path $profile.LocalPath $folder
            if (Test-ReadablePath -LiteralPath $path -Context 'CandidateFolder') {
                Write-Audit 'INFO' 'CandidateScan' ("START | standard recursive scan path=$path")
                Get-ChildItem -LiteralPath $path -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object {
                    $normalizedExt -contains $_.Extension.ToLowerInvariant()
                } | ForEach-Object { $null=$candidatePaths.Add($_.FullName) }
                Write-Audit 'INFO' 'CandidateScan' ("END | path=$path")
            }
        }
    }
    foreach ($path in $candidatePaths) {
        try { $candidateRecords.Add((Get-FileRecord (Get-Item -LiteralPath $path -Force) 'Standard' (-not [bool]$NoFileHash))) }
        catch { Write-Audit 'ERROR' 'CandidateRecord' ("$path | " + $_.Exception.Message) }
    }
}
Export-Data $candidateRecords 'candidate_files'

$summary = [pscustomobject]@{
    CaseId=$CaseId; Operator=$Operator; SessionId=$SessionId; StartUtc=$StartUtc.ToString('o')
    EndUtc=[DateTime]::UtcNow.ToString('o'); DiskCount=@($disks).Count; VolumeCount=@($volumes).Count
    RecentArtifactCount=$recentRecords.Count; CandidateFileCount=$candidateRecords.Count
    FullScan=[bool]$FullScan; IncludeNetwork=[bool]$IncludeNetwork
}
Export-Data @($summary) 'summary'

$rows = $candidateRecords | Select-Object -First 500 | ForEach-Object {
    '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td><code>{4}</code></td></tr>' -f [System.Net.WebUtility]::HtmlEncode($_.FullName),$_.Extension,$_.Length,$_.LastWriteTimeUtc,$_.SHA256
}
$html = @"
<!doctype html><html lang="it"><head><meta charset="utf-8"><title>WinForensicTriage - $SafeCase</title>
<style>body{font-family:Segoe UI,Arial;margin:2rem;color:#17202a}table{border-collapse:collapse;width:100%;font-size:12px}th,td{border:1px solid #bbb;padding:6px;vertical-align:top}th{background:#eaf2f8}code{font-size:10px;overflow-wrap:anywhere}.note{background:#fff3cd;padding:10px}</style></head><body>
<h1>WinForensicTriage</h1><p><b>Caso:</b> $([System.Net.WebUtility]::HtmlEncode($CaseId)) &nbsp; <b>Operatore:</b> $([System.Net.WebUtility]::HtmlEncode($Operator))</p>
<p><b>Sessione:</b> $SessionId<br><b>Inizio UTC:</b> $($StartUtc.ToString('o'))<br><b>Host:</b> $env:COMPUTERNAME<br><b>FQDN:</b> $([System.Net.WebUtility]::HtmlEncode($fqdn))<br><b>Produttore/modello:</b> $([System.Net.WebUtility]::HtmlEncode("$($computerSystem.Manufacturer) $($computerSystem.Model)"))<br><b>Seriale BIOS:</b> $([System.Net.WebUtility]::HtmlEncode([string]$bios.SerialNumber))<br><b>UUID:</b> $([System.Net.WebUtility]::HtmlEncode([string]$computerProduct.UUID))<br><b>Dominio/workgroup:</b> $([System.Net.WebUtility]::HtmlEncode([string]$computerSystem.Domain))</p>
<p class="note">Inventario tecnico: i risultati devono essere interpretati e verbalizzati dall'operatore. Nessun documento candidato è stato aperto dal programma.</p>
<h2>Riepilogo</h2><ul><li>Dischi: $(@($disks).Count)</li><li>Volumi: $(@($volumes).Count)</li><li>Artefatti recenti: $($recentRecords.Count)</li><li>File candidati: $($candidateRecords.Count)</li></ul>
<h2>File candidati (massimo 500 nel report HTML)</h2><table><thead><tr><th>Percorso</th><th>Tipo</th><th>Byte</th><th>Ultima modifica UTC</th><th>SHA-256</th></tr></thead><tbody>$($rows -join "`n")</tbody></table>
<p>I dataset completi sono nella cartella <code>data</code>. Le interrogazioni al Registro sono in <code>raw</code>.</p></body></html>
"@
$html | Set-Content -LiteralPath (Join-Path $SessionDir 'report.html') -Encoding UTF8
Write-Audit 'INFO' 'Report' 'Created report.html'

Write-Audit 'INFO' 'Session' 'FINALIZING | generating SHA-256 manifest'
$manifestPath = Join-Path $SessionDir 'manifest-sha256.txt'
Get-ChildItem -LiteralPath $SessionDir -File -Recurse | Where-Object { $_.FullName -ne $manifestPath } |
    Sort-Object FullName | ForEach-Object {
        $relative=$_.FullName.Substring($SessionDir.Length+1).Replace('\','/')
        $hash=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $relative"
    } | Set-Content -LiteralPath $manifestPath -Encoding ASCII

$manifestHash=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
@("Session: $SessionId","Manifest SHA-256: $manifestHash","Completed UTC: $([DateTime]::UtcNow.ToString('o'))") |
    Set-Content -LiteralPath (Join-Path $SessionDir 'FINAL_SHA256.txt') -Encoding ASCII

Write-Host "`nAcquisizione completata: $SessionDir" -ForegroundColor Green
Write-Host "Manifest SHA-256: $manifestHash" -ForegroundColor Cyan

