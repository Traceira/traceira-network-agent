#Requires -RunAsAdministrator
#Requires -Version 5.1
param(
  [string]$Version = '__VERSION__',
  [string]$BaseUrl = '__BASE_URL__',
  [string]$AgentId,
  [string]$Gateway,
  [string]$Allow,          # comma-separated IPv4 ranges
  [string]$AllowPorts,     # comma-separated, optional
  [string]$Proxy,          # optional
  [string]$TokenFile       # optional
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ReleaseKey = @'
__RELEASE_KEY__
'@

function Test-ReleaseSignature([string]$PublicKeyPem, [byte[]]$Data, [string]$SignatureBase64) {
    $b64 = ($PublicKeyPem -replace '-----BEGIN PUBLIC KEY-----', '' -replace '-----END PUBLIC KEY-----', '') -replace '\s+', ''
    try {
        $der = [Convert]::FromBase64String($b64)
    } catch {
        throw "the release key is not an ECDSA P-256 key"
    }
    if ($der.Length -ne 91 -or $der[26] -ne 0x04) {
        throw "the release key is not an ECDSA P-256 key"
    }

    $x = New-Object byte[] 32
    $y = New-Object byte[] 32
    [Array]::Copy($der, 27, $x, 0, 32)
    [Array]::Copy($der, 59, $y, 0, 32)

    $q = New-Object System.Security.Cryptography.ECPoint
    $q.X = $x
    $q.Y = $y
    $p = New-Object System.Security.Cryptography.ECParameters
    $p.Curve = [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256
    $p.Q = $q
    $ecdsa = [System.Security.Cryptography.ECDsa]::Create($p)

    try {
        $derSig = [Convert]::FromBase64String($SignatureBase64)
        if ($derSig.Length -lt 8 -or $derSig[0] -ne 0x30) {
            return $false
        }
        $pos = 1
        $seqLen = [int]$derSig[$pos]
        $pos++
        if ($seqLen -eq 0x81) {
            if ($pos -ge $derSig.Length) { return $false }
            $seqLen = [int]$derSig[$pos]
            $pos++
        } elseif ($seqLen -ge 0x80) {
            return $false
        }
        if ($pos + $seqLen -ne $derSig.Length) {
            return $false
        }

        # INTEGER r
        if ($pos -ge $derSig.Length -or $derSig[$pos] -ne 0x02) {
            return $false
        }
        $pos++
        if ($pos -ge $derSig.Length) { return $false }
        $rLen = [int]$derSig[$pos]
        $pos++
        if ($rLen -eq 0x81) {
            if ($pos -ge $derSig.Length) { return $false }
            $rLen = [int]$derSig[$pos]
            $pos++
        } elseif ($rLen -ge 0x80) {
            return $false
        }
        if ($rLen -le 0 -or ($pos + $rLen) -gt $derSig.Length) {
            return $false
        }
        $rStart = $pos
        $rEnd = $pos + $rLen
        while ($rStart -lt $rEnd -and $derSig[$rStart] -eq 0) {
            $rStart++
        }
        $rTrimmed = $rEnd - $rStart
        if ($rTrimmed -gt 32) {
            return $false
        }

        # INTEGER s
        $pos = $rEnd
        if ($pos -ge $derSig.Length -or $derSig[$pos] -ne 0x02) {
            return $false
        }
        $pos++
        if ($pos -ge $derSig.Length) { return $false }
        $sLen = [int]$derSig[$pos]
        $pos++
        if ($sLen -eq 0x81) {
            if ($pos -ge $derSig.Length) { return $false }
            $sLen = [int]$derSig[$pos]
            $pos++
        } elseif ($sLen -ge 0x80) {
            return $false
        }
        if ($sLen -le 0 -or ($pos + $sLen) -ne $derSig.Length) {
            return $false
        }
        $sStart = $pos
        $sEnd = $pos + $sLen
        while ($sStart -lt $sEnd -and $derSig[$sStart] -eq 0) {
            $sStart++
        }
        $sTrimmed = $sEnd - $sStart
        if ($sTrimmed -gt 32) {
            return $false
        }

        $sig = New-Object byte[] 64
        if ($rTrimmed -gt 0) {
            [Array]::Copy($derSig, $rStart, $sig, 32 - $rTrimmed, $rTrimmed)
        }
        if ($sTrimmed -gt 0) {
            [Array]::Copy($derSig, $sStart, $sig, 64 - $sTrimmed, $sTrimmed)
        }

        return $ecdsa.VerifyData($Data, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    } catch {
        return $false
    } finally {
        $ecdsa.Dispose()
    }
}

# 1. Refuse unreleased copies
if ($Version.StartsWith('__') -or $ReleaseKey.Contains('__RELEASE_KEY__')) {
    throw "this copy of the script is not from a release; download install.ps1 from a release"
}

# 2. Refuse unsupported architectures
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw "unsupported architecture: $env:PROCESSOR_ARCHITECTURE (supported: AMD64)"
}

# 3. Paths
$programDir = Join-Path $env:ProgramFiles 'TraceiraAgent'
$exe = Join-Path $programDir 'traceira-agent.exe'
$dataDir = Join-Path $env:ProgramData 'TraceiraAgent'
$logDir = Join-Path $dataDir 'logs'
$configPath = Join-Path $dataDir 'config.toml'
$tokenPath = Join-Path $dataDir 'token'

# Any local user can create folders in ProgramData. A data folder or file that someone else
# owns, or that is a link, could expose the token or change the allow-list, so it is refused.
$trustedOwners = @('S-1-5-32-544', 'S-1-5-18', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
function Assert-TrustedPath([string]$Path) {
    try {
        $attributes = [IO.File]::GetAttributes($Path)
    } catch {
        $e = $_.Exception
        if ($e.InnerException) { $e = $e.InnerException }
        if ($e -is [IO.FileNotFoundException] -or $e -is [IO.DirectoryNotFoundException]) {
            return
        }
        throw
    }
    if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "$Path is a link or junction; check it, delete it and run the installer again"
    }
    $owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($trustedOwners -notcontains $owner) {
        throw "$Path is owned by $owner, not by Administrators or SYSTEM; check it, delete it and run the installer again"
    }
}
$dataPaths = @($dataDir, $logDir, $configPath, $tokenPath)
foreach ($path in $dataPaths) {
    Assert-TrustedPath $path
}

# 4. Configuration mode
$isNewConfig = [bool]$AgentId
$allowItems = $null
$portItems = $null
$validPattern = '^[A-Za-z0-9.:/_-]+$'

if ($isNewConfig) {
    if (-not $Gateway) {
        throw "Usage: install.ps1 -AgentId <id> -Gateway <gateway> -Allow <ranges> [-AllowPorts <ports>] [-Proxy <proxy>] [-TokenFile <file>]"
    }
    if ([string]::IsNullOrWhiteSpace($Allow)) {
        if ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
            $Allow = Read-Host 'Allowed address ranges for this agent (comma-separated, for example 10.20.0.0/16)'
        }
        if ([string]::IsNullOrWhiteSpace($Allow)) {
            throw "Usage: install.ps1 -AgentId <id> -Gateway <gateway> -Allow <ranges> [-AllowPorts <ports>] [-Proxy <proxy>] [-TokenFile <file>]"
        }
    }
    if ($AgentId -notmatch $validPattern) {
        throw "invalid AgentId: '$AgentId'"
    }
    if ($Gateway -notmatch $validPattern) {
        throw "invalid Gateway: '$Gateway'"
    }
    if ($Proxy -and $Proxy -notmatch $validPattern) {
        throw "invalid Proxy: '$Proxy'"
    }

    $allowItems = @($Allow.Split(','))
    if ($allowItems.Count -eq 0) {
        throw "invalid Allow: empty list"
    }
    foreach ($item in $allowItems) {
        if ($item -notmatch $validPattern) {
            throw "invalid Allow item: '$item'"
        }
    }

    if ($PSBoundParameters.ContainsKey('AllowPorts')) {
        $portItems = @($AllowPorts.Split(','))
        if ($portItems.Count -eq 0) {
            throw "invalid AllowPorts: empty list"
        }
        foreach ($item in $portItems) {
            if ($item -notmatch $validPattern) {
                throw "invalid AllowPorts item: '$item'"
            }
        }
    }
} elseif (-not (Test-Path $configPath)) {
    throw "Usage: install.ps1 -AgentId <id> -Gateway <gateway> -Allow <ranges> [-AllowPorts <ports>] [-Proxy <proxy>] [-TokenFile <file>]"
}

# 5. Download into temporary directory
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$tempDir = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $tempDir -Force

$checkExit = 0
try {
    $zip = "traceira-agent-$Version-x86_64-pc-windows-msvc.zip"
    $zipPath = Join-Path $tempDir $zip
    $sumsPath = Join-Path $tempDir 'SHA256SUMS'
    $sigPath = Join-Path $tempDir 'SHA256SUMS.sig'

    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/v$Version/$zip" -OutFile $zipPath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/v$Version/SHA256SUMS" -OutFile $sumsPath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/v$Version/SHA256SUMS.sig" -OutFile $sigPath

    # 6. Verify before writing outside temporary directory
    if (-not (Test-ReleaseSignature $ReleaseKey ([IO.File]::ReadAllBytes($sumsPath)) ([IO.File]::ReadAllText($sigPath).Trim()))) {
        throw "signature check failed: SHA256SUMS is not signed by the release key"
    }

    $sumsLines = [IO.File]::ReadAllLines($sumsPath)
    $matchingLines = @($sumsLines | Where-Object {
        $fields = $_.Trim() -split '\s+'
        if ($fields.Length -ge 2) {
            $name = $fields[1]
            if ($name.StartsWith('*')) { $name = $name.Substring(1) }
            $name -eq $zip
        }
    })
    if ($matchingLines.Count -ne 1) {
        throw "checksum check failed for $zip"
    }
    $expectedHash = ($matchingLines[0].Trim() -split '\s+')[0].ToLowerInvariant()
    $actualHash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "checksum check failed for $zip"
    }

    Expand-Archive -Path $zipPath -DestinationPath $tempDir -Force
    $extractedExe = Join-Path (Join-Path $tempDir "traceira-agent-$Version-x86_64-pc-windows-msvc") 'traceira-agent.exe'
    if (-not (Test-Path $extractedExe)) {
        throw "extracted archive does not contain traceira-agent.exe"
    }

    # 7. Token (new configuration only)
    $token = $null
    if ($isNewConfig) {
        if ($TokenFile) {
            if (-not (Test-Path $TokenFile)) {
                throw "token file not found: $TokenFile"
            }
            $lines = [IO.File]::ReadAllLines($TokenFile)
            if ($lines.Length -eq 0) {
                throw "no token given"
            }
            $token = $lines[0].Trim()
        } else {
            $sec = Read-Host -AsSecureString 'Agent token'
            $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
            try {
                $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            } finally {
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
        }
        if ([string]::IsNullOrEmpty($token)) {
            throw "no token given"
        }
        if ($token -notmatch '^[A-Za-z0-9_-]+$') {
            throw "invalid token: only letters, digits, '-' and '_' are allowed"
        }
    }

    # 8. Install
    $svc = Get-Service -Name 'TraceiraAgent' -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') {
        Stop-Service -Name 'TraceiraAgent'
    }

    if (-not (Test-Path $programDir)) {
        $null = New-Item -ItemType Directory -Path $programDir -Force
    }
    Copy-Item -Path $extractedExe -Destination $exe -Force

    if (-not $svc) {
        New-Service -Name 'TraceiraAgent' -DisplayName 'Traceira Agent' -BinaryPathName "`"$exe`" service" -StartupType Automatic
    }
    & sc.exe config TraceiraAgent obj= "NT SERVICE\TraceiraAgent"
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe config failed with exit code $LASTEXITCODE"
    }
    & sc.exe failure TraceiraAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe failure failed with exit code $LASTEXITCODE"
    }

    # The service exists now, so its account can be granted access as soon as the folder is made.
    if (-not (Test-Path $dataDir)) {
        $null = New-Item -ItemType Directory -Path $dataDir -Force
    }
    & icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' 'NT SERVICE\TraceiraAgent:(OI)(CI)RX'
    if ($LASTEXITCODE -ne 0) {
        throw "icacls on data directory failed with exit code $LASTEXITCODE"
    }
    if (-not (Test-Path $logDir)) {
        $null = New-Item -ItemType Directory -Path $logDir -Force
    }
    & icacls.exe $logDir /grant 'NT SERVICE\TraceiraAgent:(OI)(CI)M'
    if ($LASTEXITCODE -ne 0) {
        throw "icacls on log directory failed with exit code $LASTEXITCODE"
    }
    # Again, for anything created in the moment before the folder was locked.
    foreach ($path in $dataPaths) {
        Assert-TrustedPath $path
    }

    if ($isNewConfig) {
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        [IO.File]::WriteAllText($tokenPath, $token, $utf8NoBom)

        $allowToml = ($allowItems | ForEach-Object { "'$_'" }) -join ', '
        $configLines = @(
            "# Written by install.ps1."
            "gateway = '$Gateway'"
            "agent_id = '$AgentId'"
            "token_file = '$tokenPath'"
            "allow = [$allowToml]"
        )
        if ($PSBoundParameters.ContainsKey('AllowPorts')) {
            $portsToml = ($portItems | ForEach-Object { "'$_'" }) -join ', '
            $configLines += "allow_ports = [$portsToml]"
        }
        if ($PSBoundParameters.ContainsKey('Proxy')) {
            $configLines += "proxy = '$Proxy'"
        }
        $configContent = ($configLines -join "`r`n") + "`r`n"
        [IO.File]::WriteAllText($configPath, $configContent, $utf8NoBom)
    }

    Start-Service -Name 'TraceiraAgent'

    # 9. Verification check
    & $exe check --config $configPath
    $checkExit = $LASTEXITCODE
    Write-Output "installed Traceira Agent $Version; service TraceiraAgent is set to start automatically and is running"
    if ($checkExit -eq 0) {
        Write-Output "check: ok"
    } else {
        Write-Output "check failed; the service keeps retrying"
    }
} finally {
    if (Test-Path $tempDir) {
        Remove-Item -Path $tempDir -Recurse -Force
    }
}

exit $checkExit
