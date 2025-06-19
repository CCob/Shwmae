[CmdletBinding()]
param(
    [string] $OutputPath,

    [string] $CachePath = (Join-Path $env:LOCALAPPDATA 'Shwmae\NgcIsoAbiBuilder'),

    [string] $DbgHelpPath,

    [switch] $RefreshMetadata
)

$ErrorActionPreference = 'Stop'
$interfaceId = [Guid]'0f9719b5-6a85-4bad-abdf-d8a678600f9b'
$repositoryProjectPath = Join-Path $PSScriptRoot '..\..\Shwmae\Shwmae.csproj'
$repositoryNtCoreLibPath = Join-Path $PSScriptRoot '..\..\Shwmae\NtCoreLib.dll'
$localNtCoreLibPath = Join-Path $PSScriptRoot 'NtCoreLib.dll'

if (-not $OutputPath) {
    if (Test-Path -LiteralPath $repositoryProjectPath -PathType Leaf) {
        $OutputPath = Join-Path $PSScriptRoot '..\..\Shwmae\NgcIsoAbi.json'
    }
    else {
        $OutputPath = Join-Path $PSScriptRoot 'NgcIsoAbi.json'
    }
}

$ntCoreLibPath = if (Test-Path -LiteralPath $repositoryNtCoreLibPath -PathType Leaf) {
    $repositoryNtCoreLibPath
}
else {
    $localNtCoreLibPath
}

function Resolve-DbgHelpPath {
    param([string] $RequestedPath)

    if ($RequestedPath) {
        if (-not (Test-Path -LiteralPath $RequestedPath -PathType Leaf)) {
            throw "DbgHelp was not found at '$RequestedPath'."
        }
        return (Resolve-Path -LiteralPath $RequestedPath).Path
    }

    $candidates = @(
        'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\dbghelp.dll',
        'C:\Program Files\Windows Kits\10\Debuggers\x64\dbghelp.dll'
    )

    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }

    throw 'The Windows SDK x64 debugger copy of dbghelp.dll is required. Pass it with -DbgHelpPath.'
}

function Expand-GzipText {
    param([string] $Path)

    $inputStream = [IO.File]::OpenRead($Path)
    try {
        $gzipStream = New-Object IO.Compression.GzipStream(
            $inputStream,
            [IO.Compression.CompressionMode]::Decompress)
        try {
            $reader = New-Object IO.StreamReader($gzipStream)
            try {
                return $reader.ReadToEnd()
            }
            finally {
                $reader.Dispose()
            }
        }
        finally {
            $gzipStream.Dispose()
        }
    }
    finally {
        $inputStream.Dispose()
    }
}

function Get-EntryVersion {
    param($Entry)

    if ($Entry.fileInfo.version) {
        $fileVersion = ($Entry.fileInfo.version -split '\s+')[0]
        $null = [Version]$fileVersion
        return $fileVersion
    }

    $versions = @()
    foreach ($windowsVersion in @($Entry.windowsVersions.PSObject.Properties)) {
        foreach ($update in @($windowsVersion.Value.PSObject.Properties)) {
            foreach ($assembly in @($update.Value.assemblies.PSObject.Properties)) {
                $version = $assembly.Value.assemblyIdentity.version
                if ($version) {
                    $versions += $version
                }
            }
        }
    }

    $versions = @($versions | Sort-Object -Unique)
    if ($versions.Count -ne 1) {
        throw "Expected one NgcIso version for an index entry, found: $($versions -join ', ')."
    }

    return $versions[0]
}

function Get-WinbindexEntries {
    param(
        [string] $MetadataPath,
        [string] $MetadataUrl,
        [switch] $Refresh
    )

    if ($Refresh -or -not (Test-Path -LiteralPath $MetadataPath -PathType Leaf)) {
        Write-Host "Downloading Winbindex metadata from $MetadataUrl"
        Invoke-WebRequest -Uri $MetadataUrl -OutFile $MetadataPath
    }

    $metadata = (Expand-GzipText -Path $MetadataPath) | ConvertFrom-Json
    $entries = foreach ($property in @($metadata.PSObject.Properties)) {
        $fileInfo = $property.Value.fileInfo
        if ($null -eq $fileInfo.timestamp -or -not $fileInfo.virtualSize) {
            continue
        }

        $versionText = Get-EntryVersion -Entry $property.Value
        [pscustomobject]@{
            Version = $versionText
            SortVersion = [Version]$versionText
            Sha256 = $property.Name
            Timestamp = [uint32]$fileInfo.timestamp
            VirtualSize = [uint32]$fileInfo.virtualSize
        }
    }

    return @($entries | Sort-Object SortVersion)
}

function Get-SymbolServerBinaryUrl {
    param(
        $Entry,
        [string] $FileName
    )

    $index = '{0:X8}{1:x}' -f $Entry.Timestamp, $Entry.VirtualSize
    return "https://msdl.microsoft.com/download/symbols/$FileName/$index/$FileName"
}

function Get-LayoutFingerprint {
    param(
        [Collections.Specialized.OrderedDictionary] $Operations,
        [string[]] $Flags
    )

    $operationFingerprint = (($Operations.GetEnumerator() | ForEach-Object {
        '{0}={1}' -f $_.Key, $_.Value
    }) -join "`n")
    return $operationFingerprint + "`n--flags--`n" + ($Flags -join "`n")
}

function Get-NgcIsoLayout {
    param(
        $Entry,
        [string] $BinaryCachePath,
        [string] $SymbolCachePath,
        [string] $ResolvedDbgHelpPath
    )

    $versionDirectory = Join-Path $BinaryCachePath $Entry.Version
    $binaryPath = Join-Path $versionDirectory 'NgcIso.exe'
    if (-not (Test-Path -LiteralPath $binaryPath -PathType Leaf)) {
        New-Item -ItemType Directory -Path $versionDirectory -Force | Out-Null
        $binaryUrl = Get-SymbolServerBinaryUrl -Entry $Entry -FileName 'NgcIso.exe'
        Write-Host "Downloading NgcIso $($Entry.Version)"
        Invoke-WebRequest -Uri $binaryUrl -OutFile $binaryPath
    }

    $actualHash = (Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash
    if ($actualHash -ne $Entry.Sha256) {
        throw "SHA256 mismatch for NgcIso $($Entry.Version)."
    }

    $flags = [NtCoreLib.Win32.Rpc.Server.RpcServerParserFlags]::ResolveStructureNames -bor
        [NtCoreLib.Win32.Rpc.Server.RpcServerParserFlags]::SymSrvFallback

    Write-Host "Extracting RPC operations for NgcIso $($Entry.Version)"
    $servers = @([NtCoreLib.Win32.Rpc.Server.RpcServer]::ParsePeFile(
        $binaryPath,
        $ResolvedDbgHelpPath,
        $SymbolCachePath,
        $flags))

    $server = @($servers | Where-Object {
        $_.InterfaceId -eq $interfaceId -and
        $_.InterfaceVersion.Major -eq 1 -and
        $_.InterfaceVersion.Minor -eq 0
    })

    if ($server.Count -ne 1) {
        throw "Expected one NgcIso RPC interface in $($Entry.Version), found $($server.Count)."
    }

    $operations = [ordered]@{}
    foreach ($procedure in @($server[0].Procedures | Sort-Object ProcNum)) {
        if (-not $procedure.Name) {
            throw "The PDB did not resolve a name for opnum $($procedure.ProcNum) in $($Entry.Version)."
        }
        $operationName = $procedure.Name
        if ($operations.Contains($operationName)) {
            # Public symbols can legitimately resolve more than one dispatch
            # entry to the same implementation function. Preserve both opnums
            # without making ordinary, uniquely named operations harder to use.
            $operationName = '{0}#{1}' -f $procedure.Name, $procedure.ProcNum
        }
        $operations.Add($operationName, [int]$procedure.ProcNum)
    }

    $abiFlags = @()
    if ($operations.Contains('s_TestNgcIsoEncryptData')) {
        $abiFlags += 'TestEncryptOracle'
    }
    if ($operations.Contains('s_TestNgcIsoDecryptData')) {
        $abiFlags += 'TestDecryptOracle'
    }

    return [pscustomobject]@{
        Version = $Entry.Version
        Operations = $operations
        Flags = $abiFlags
        Fingerprint = Get-LayoutFingerprint -Operations $operations -Flags $abiFlags
    }
}

function Get-NgcSvcCacheTableLayout {
    param(
        $Entry,
        [string] $Architecture,
        [string] $BinaryCachePath,
        [string] $SymbolCachePath
    )

    $versionDirectory = Join-Path $BinaryCachePath $Entry.Version
    $binaryPath = Join-Path $versionDirectory 'ngcsvc.dll'
    if (-not (Test-Path -LiteralPath $binaryPath -PathType Leaf)) {
        New-Item -ItemType Directory -Path $versionDirectory -Force | Out-Null
        $binaryUrl = Get-SymbolServerBinaryUrl -Entry $Entry -FileName 'ngcsvc.dll'
        Write-Host "Downloading $Architecture ngcsvc $($Entry.Version)"
        Invoke-WebRequest -Uri $binaryUrl -OutFile $binaryPath
    }

    $actualHash = (Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash
    if ($actualHash -ne $Entry.Sha256) {
        throw "SHA256 mismatch for ngcsvc $($Entry.Version)."
    }

    Write-Host "Extracting PinCacheManager RVA for ngcsvc $($Entry.Version)"
    $image = [NtCoreLib.Image.ImageFile]::Parse(
        $binaryPath,
        [NtCoreLib.Image.ImageFileParseOptions]::new())
    $resolver = [NtCoreLib.Win32.Debugger.Symbols.SymbolResolver]::Create(
        $image,
        $SymbolCachePath)
    try {
        $modules = @($resolver.GetLoadedModules($true))
        if ($modules.Count -ne 1) {
            throw "Expected one symbol module for ngcsvc $($Entry.Version), found $($modules.Count)."
        }

        $symbols = @($resolver.EnumerateSymbols(
            $modules[0].BaseAddress,
            '*PinCacheManager*') | Where-Object {
                $_.Name -match "PinCacheManager::Instance.*::pinCacheManager$"
            })
        if ($symbols.Count -ne 1) {
            throw "Expected one PinCacheManager global in ngcsvc $($Entry.Version), found $($symbols.Count)."
        }

        $address = [uint64]$symbols[0].Address
        $baseAddress = [uint64]$modules[0].BaseAddress.ToInt64()
        if ($address -le $baseAddress) {
            throw "The PinCacheManager address in ngcsvc $($Entry.Version) is not image-relative."
        }

        return [pscustomobject]@{
            Architecture = $Architecture
            Version = $Entry.Version
            SortVersion = [Version]$Entry.Version
            PinCacheManagerRva = $address - $baseAddress
        }
    }
    finally {
        $resolver.Dispose()
    }
}

if (-not (Test-Path -LiteralPath $ntCoreLibPath -PathType Leaf)) {
    throw "NtCoreLib.dll was not found at '$ntCoreLibPath'."
}

$resolvedDbgHelpPath = Resolve-DbgHelpPath -RequestedPath $DbgHelpPath
$resolvedCachePath = [IO.Path]::GetFullPath($CachePath)
$metadataPath = Join-Path $resolvedCachePath 'winbindex-ngciso.exe.json.gz'
$binaryCachePath = Join-Path $resolvedCachePath 'binaries'
$symbolCachePath = Join-Path $resolvedCachePath 'symbols'
New-Item -ItemType Directory -Path $resolvedCachePath -Force | Out-Null
New-Item -ItemType Directory -Path $binaryCachePath -Force | Out-Null
New-Item -ItemType Directory -Path $symbolCachePath -Force | Out-Null

Add-Type -Path (Resolve-Path -LiteralPath $ntCoreLibPath).Path
[NtCoreLib.Win32.Debugger.Symbols.SymbolResolver]::DefaultDbgHelpPath = $resolvedDbgHelpPath
[NtCoreLib.Win32.Debugger.Symbols.SymbolResolver]::DefaultSymbolPath =
    "srv*$symbolCachePath*https://msdl.microsoft.com/download/symbols"

$entries = @(Get-WinbindexEntries `
    -MetadataPath $metadataPath `
    -MetadataUrl 'https://m417z.com/winbindex-data-arm64/by_filename_compressed/ngciso.exe.json.gz' `
    -Refresh:$RefreshMetadata)

if ($entries.Count -eq 0) {
    throw 'Winbindex returned no downloadable NgcIso versions.'
}

Write-Host "Found $($entries.Count) downloadable NgcIso versions."
$analysisByIndex = @{}
$unavailableIndices = @{}

function Get-Analysis {
    param([int] $Index)

    if ($unavailableIndices.ContainsKey($Index)) {
        return $null
    }

    if (-not $analysisByIndex.ContainsKey($Index)) {
        try {
            $analysisByIndex[$Index] = Get-NgcIsoLayout `
                -Entry $entries[$Index] `
                -BinaryCachePath $binaryCachePath `
                -SymbolCachePath $symbolCachePath `
                -ResolvedDbgHelpPath $resolvedDbgHelpPath
        }
        catch {
            $unavailableIndices[$Index] = $_.Exception.Message
            Write-Warning "Skipping NgcIso $($entries[$Index].Version): $($_.Exception.Message)"
            return $null
        }
    }
    return $analysisByIndex[$Index]
}

function Get-Probe {
    param(
        [int] $Low,
        [int] $High,
        [int] $Preferred
    )

    for ($distance = 0; $distance -le ($High - $Low); $distance++) {
        $candidateIndices = if ($distance -eq 0) {
            @($Preferred)
        }
        else {
            @(($Preferred - $distance), ($Preferred + $distance))
        }

        foreach ($candidate in $candidateIndices) {
            if ($candidate -lt $Low -or $candidate -gt $High) {
                continue
            }

            $layout = Get-Analysis -Index $candidate
            if ($null -ne $layout) {
                return [pscustomobject]@{
                    Index = $candidate
                    Layout = $layout
                }
            }
        }
    }

    return $null
}

function Get-VersionSlice {
    param(
        [int] $Low,
        [int] $High
    )

    $versions = for ($index = $Low; $index -le $High; $index++) {
        if (-not $unavailableIndices.ContainsKey($index)) {
            $entries[$index].Version
        }
    }
    return @($versions)
}

# NgcIso's RPC interface evolves by adding/reordering procedures. Starting at
# the oldest image, find the first version whose complete named operation map
# differs, then repeat from that boundary. This needs O(layouts * log versions)
# downloads instead of downloading every indexed image.
$groups = @()
$firstProbe = Get-Probe -Low 0 -High ($entries.Count - 1) -Preferred 0
$lastProbe = Get-Probe -Low 0 -High ($entries.Count - 1) -Preferred ($entries.Count - 1)
if ($null -eq $firstProbe -or $null -eq $lastProbe) {
    throw 'No indexed NgcIso images could be downloaded and analyzed.'
}

$start = $firstProbe.Index
$last = $lastProbe.Index
$startLayout = $firstProbe.Layout

while ($start -le $last) {
    $lastLayout = Get-Analysis -Index $last
    if ($startLayout.Fingerprint -eq $lastLayout.Fingerprint) {
        $groups += [pscustomobject]@{
            Versions = Get-VersionSlice -Low $start -High $last
            Flags = $startLayout.Flags
            Operations = $startLayout.Operations
        }
        break
    }

    $low = $start + 1
    $high = $last
    $boundaryProbe = $null
    while ($low -le $high) {
        $middle = [int][Math]::Floor(($low + $high) / 2)
        $middleProbe = Get-Probe -Low $low -High $high -Preferred $middle
        if ($null -eq $middleProbe) {
            break
        }

        if ($middleProbe.Layout.Fingerprint -eq $startLayout.Fingerprint) {
            $low = $middleProbe.Index + 1
        }
        else {
            $boundaryProbe = $middleProbe
            $high = $middleProbe.Index - 1
        }
    }

    if ($null -eq $boundaryProbe) {
        throw "Could not locate the ABI boundary after NgcIso $($entries[$start].Version)."
    }

    $boundary = $boundaryProbe.Index
    $groups += [pscustomobject]@{
        Versions = Get-VersionSlice -Low $start -High ($boundary - 1)
        Flags = $startLayout.Flags
        Operations = $startLayout.Operations
    }

    $start = $boundary
    $startLayout = $boundaryProbe.Layout
}

$ngcSvcLayouts = @()
$unavailableNgcSvcVersions = @{}
$ngcSvcEntryCount = 0
$ngcSvcArchitectures = [ordered]@{
    Arm64 = [pscustomobject]@{
        CacheName = 'arm64'
        MetadataUrl = 'https://m417z.com/winbindex-data-arm64/by_filename_compressed/ngcsvc.dll.json.gz'
    }
    Amd64 = [pscustomobject]@{
        CacheName = 'amd64'
        MetadataUrl = 'https://winbindex.m417z.com/data/by_filename_compressed/ngcsvc.dll.json.gz'
    }
}
foreach ($architecture in $ngcSvcArchitectures.Keys) {
    $architectureSource = $ngcSvcArchitectures[$architecture]
    $winbindexArchitecture = $architectureSource.CacheName
    $ngcSvcMetadataPath = Join-Path $resolvedCachePath (
        "winbindex-ngcsvc-$winbindexArchitecture.dll.json.gz")
    $ngcSvcBinaryCachePath = Join-Path $binaryCachePath (
        "ngcsvc-$winbindexArchitecture")
    New-Item -ItemType Directory -Path $ngcSvcBinaryCachePath -Force | Out-Null

    $architectureEntries = @(Get-WinbindexEntries `
        -MetadataPath $ngcSvcMetadataPath `
        -MetadataUrl $architectureSource.MetadataUrl `
        -Refresh:$RefreshMetadata | Where-Object {
            $_.SortVersion -ge [Version]'10.0.26100.1'
        })

    # Winbindex can lag a currently installed cumulative update. Include the
    # host's native ngcsvc.dll as well so an ABI refresh immediately supports
    # the machine on which it was generated.
    $nativeArchitecture = switch ($env:PROCESSOR_ARCHITECTURE) {
        'AMD64' { 'Amd64' }
        'ARM64' { 'Arm64' }
        default { $null }
    }
    if ($nativeArchitecture -eq $architecture) {
        $systemNgcSvcPath = Join-Path $env:windir 'System32\ngcsvc.dll'
        if (Test-Path -LiteralPath $systemNgcSvcPath -PathType Leaf) {
            $systemNgcSvcVersion = (
                [Diagnostics.FileVersionInfo]::GetVersionInfo($systemNgcSvcPath).FileVersion `
                    -split '\s+')[0]
            $systemNgcSvcSortVersion = [Version]$systemNgcSvcVersion
            if ($systemNgcSvcSortVersion -ge [Version]'10.0.26100.1' -and
                -not @($architectureEntries.Version).Contains($systemNgcSvcVersion)) {
                $systemVersionDirectory = Join-Path $ngcSvcBinaryCachePath $systemNgcSvcVersion
                $systemBinaryCachePath = Join-Path $systemVersionDirectory 'ngcsvc.dll'
                New-Item -ItemType Directory -Path $systemVersionDirectory -Force | Out-Null
                Copy-Item -LiteralPath $systemNgcSvcPath -Destination $systemBinaryCachePath -Force
                $architectureEntries += [pscustomobject]@{
                    Version = $systemNgcSvcVersion
                    SortVersion = $systemNgcSvcSortVersion
                    Sha256 = (Get-FileHash -LiteralPath $systemBinaryCachePath -Algorithm SHA256).Hash
                    Timestamp = [uint32]0
                    VirtualSize = [uint32]0
                }
                $architectureEntries = @($architectureEntries | Sort-Object SortVersion)
                Write-Host "Added native $architecture ngcsvc $systemNgcSvcVersion from this host."
            }
        }
    }
    $ngcSvcEntryCount += $architectureEntries.Count

    foreach ($entry in $architectureEntries) {
        try {
            $ngcSvcLayouts += Get-NgcSvcCacheTableLayout `
                -Entry $entry `
                -Architecture $architecture `
                -BinaryCachePath $ngcSvcBinaryCachePath `
                -SymbolCachePath $symbolCachePath
        }
        catch {
            $key = "$architecture/$($entry.Version)"
            $unavailableNgcSvcVersions[$key] = $_.Exception.Message
            Write-Warning "Skipping $architecture ngcsvc $($entry.Version): $($_.Exception.Message)"
        }
    }
}

# This ARM64 build is used by the original rto-whfb inventory implementation
# but is not currently present in Winbindex. Keep the independently verified
# mapping until the image becomes available to the normal symbol-driven pass.
$knownNgcSvcLayouts = @(
    [pscustomobject]@{
        Architecture = 'Arm64'
        Version = '10.0.26100.8117'
        SortVersion = [Version]'10.0.26100.8117'
        PinCacheManagerRva = [uint64]0x13E390
    }
)
foreach ($knownLayout in $knownNgcSvcLayouts) {
    $existingLayout = @($ngcSvcLayouts | Where-Object {
        $_.Architecture -eq $knownLayout.Architecture -and
        $_.Version -eq $knownLayout.Version
    })
    if ($existingLayout.Count -gt 1) {
        throw "More than one generated cache-table mapping exists for $($knownLayout.Architecture) ngcsvc $($knownLayout.Version)."
    }
    if ($existingLayout.Count -eq 1) {
        if ([uint64]$existingLayout[0].PinCacheManagerRva -ne
            [uint64]$knownLayout.PinCacheManagerRva) {
            throw "The generated cache-table RVA for $($knownLayout.Architecture) ngcsvc $($knownLayout.Version) does not match the verified mapping."
        }
    }
    else {
        $ngcSvcLayouts += $knownLayout
        $ngcSvcEntryCount++
    }
}

$ngcSvcCacheTableGroups = @($ngcSvcLayouts |
    Group-Object Architecture, PinCacheManagerRva | ForEach-Object {
        [pscustomobject]@{
            Architecture = $_.Group[0].Architecture
            Versions = @($_.Group | Sort-Object SortVersion | ForEach-Object Version)
            PinCacheManagerRva = [uint64]$_.Group[0].PinCacheManagerRva
        }
    } | Sort-Object Architecture, { [Version]$_.Versions[0] })

$document = [ordered]@{
    Abis = @($groups | ForEach-Object {
        [ordered]@{
            Versions = @($_.Versions)
            Flags = @($_.Flags)
            Operations = $_.Operations
        }
    })
    NgcSvcCacheTables = @($ngcSvcCacheTableGroups | ForEach-Object {
        [ordered]@{
            Architecture = $_.Architecture
            Versions = @($_.Versions)
            PinCacheManagerRva = $_.PinCacheManagerRva
        }
    })
}

$resolvedOutputPath = [IO.Path]::GetFullPath($OutputPath)
$outputDirectory = Split-Path -Parent $resolvedOutputPath
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
$document | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $resolvedOutputPath -Encoding UTF8

Write-Host "Wrote $($groups.Count) ABI layouts to $resolvedOutputPath"
Write-Host "Downloaded and analyzed $($analysisByIndex.Count) of $($entries.Count) versions."
Write-Host "Downloaded and analyzed $($ngcSvcLayouts.Count) of $ngcSvcEntryCount ngcsvc architecture/version pairs."
if ($unavailableIndices.Count) {
    Write-Warning "Excluded $($unavailableIndices.Count) versions whose indexed image could not be verified."
}
if ($unavailableNgcSvcVersions.Count) {
    Write-Warning "Excluded $($unavailableNgcSvcVersions.Count) ngcsvc versions whose cache-table RVA could not be resolved."
}
