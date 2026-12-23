<#
.SYNOPSIS
  Installs the MSI and connects a WireGuard tunnel as a normal (not elevated) user.

.DESCRIPTION
  Everything between the app and the service depends on Windows itself: the pipe's access
  rights, the service manager, the caller checks, the client manifest and the WireGuard driver.
  Type checks and unit tests do not see any of it, and an administrator bypasses most of it.
  2.4.0 and 2.4.1 passed every test and could not connect for a normal user.

  Run it elevated on a throwaway machine (CI): it installs the client and creates a user.
#>
param([Parameter(Mandatory)][string]$Msi)
$ErrorActionPreference = 'Stop'

$user = 'xgsmoke'
$tunnel = 'smoke'
$work = Join-Path $env:PUBLIC 'xguard-smoke'
New-Item -ItemType Directory -Force $work | Out-Null

function Show-Logs {
    $dir = "$env:SystemRoot\System32\config\systemprofile\AppData\Local\XGuard\logs"
    Get-ChildItem $dir -File -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host "--- service log: $($_.Name)"
        Get-Content $_.FullName -Tail 60
    }
}

# Runs the installed app's command line as the normal user and returns its output.
function Invoke-Client([string[]]$Arguments) {
    $out = Join-Path $work 'out.txt'
    $err = Join-Path $work 'err.txt'
    # Start-Process hands over this process's environment, whose profile folders belong to the
    # administrator; Windows resolves the known folders (AppData) through USERPROFILE.
    $userHome = "$env:SystemDrive\Users\$user"
    $profileVars = @{
        USERNAME = $user; USERPROFILE = $userHome; HOMEPATH = "\Users\$user"
        APPDATA = "$userHome\AppData\Roaming"; LOCALAPPDATA = "$userHome\AppData\Local"
        TEMP = "$userHome\AppData\Local\Temp"; TMP = "$userHome\AppData\Local\Temp"
    }
    $saved = @{}
    foreach ($name in $profileVars.Keys) {
        $saved[$name] = [Environment]::GetEnvironmentVariable($name)
        [Environment]::SetEnvironmentVariable($name, $profileVars[$name])
    }
    try {
        $process = Start-Process -FilePath $client -ArgumentList $Arguments `
            -Credential $credential -LoadUserProfile -WorkingDirectory $work -PassThru `
            -RedirectStandardOutput $out -RedirectStandardError $err
    }
    finally {
        foreach ($name in $saved.Keys) {
            [Environment]::SetEnvironmentVariable($name, $saved[$name])
        }
    }
    if (-not $process.WaitForExit(90000)) {
        $process.Kill()
        throw "xguard-client $Arguments did not finish in 90 seconds"
    }
    $stdout = "$(Get-Content $out -Raw)"
    $stderr = "$(Get-Content $err -Raw)"
    Write-Host "> xguard-client $Arguments`n$stdout$stderr"
    return @{ Out = $stdout; Err = $stderr }
}

function Assert([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw "FAILED: $Message" }
    Write-Host "ok: $Message"
}

try {
    Write-Host "Session $((Get-Process -Id $PID).SessionId), $([Environment]::OSVersion.VersionString)"
    $install = Start-Process msiexec -Wait -PassThru -ArgumentList `
        '/i', "`"$((Resolve-Path $Msi).Path)`"", '/qn', '/norestart', '/l*v', "`"$work\msi.log`""
    if ($install.ExitCode -notin 0, 3010) {
        Get-Content "$work\msi.log" -Tail 60
        throw "msiexec failed with $($install.ExitCode)"
    }
    $service = Get-Service XGuardService
    $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    Assert $true 'the MSI installs and the service runs'

    $client = Join-Path $env:ProgramFiles 'XGuard\xguard-client.exe'
    Assert (Test-Path $client) "$client is installed"

    $password = ConvertTo-SecureString "Xg1!$([guid]::NewGuid())" -AsPlainText -Force
    New-LocalUser -Name $user -Password $password | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user -ErrorAction SilentlyContinue
    $admins = Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object Name
    Assert (-not ($admins -match "\\$user$")) 'the test user is not an administrator'
    $credential = [pscredential]::new("$env:COMPUTERNAME\$user", $password)
    # The user writes nothing here; the redirected output files belong to this script.
    icacls $work /grant "${user}:(OI)(CI)RX" | Out-Null

    # Creates the user's database, then adds a tunnel to it (the app imports tunnels only in its
    # window). Random keys: no peer answers, but the interface must come up.
    Invoke-Client '--json', 'status' | Out-Null
    $db = Get-ChildItem "$env:SystemDrive\Users\$user\AppData\Roaming\local.xguard" -Filter '*.db' |
        Select-Object -First 1
    Assert ($null -ne $db) 'the app created its database'
    @'
import base64, os, sqlite3, sys
key = lambda: base64.b64encode(os.urandom(32)).decode()
db = sqlite3.connect(sys.argv[1])
db.execute(
    "INSERT INTO tunnel (name, pubkey, prvkey, address, server_pubkey, allowed_ips, endpoint,"
    " route_all_traffic, persistent_keep_alive) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 25)",
    (sys.argv[2], key(), key(), "10.99.0.2/32", key(), "10.99.0.0/24", "127.0.0.1:51820"),
)
db.commit()
'@ | Set-Content "$work\seed.py"
    python "$work\seed.py" $db.FullName $tunnel
    if ($LASTEXITCODE -ne 0) { throw 'could not add the test tunnel' }

    $connect = Invoke-Client '--json', 'connect', $tunnel, '--tunnel'
    Assert ($connect.Out -match '"connected"') 'a normal user can connect'
    $address = Get-NetIPAddress -IPAddress '10.99.0.2' -ErrorAction SilentlyContinue
    Assert ($null -ne $address) 'the tunnel interface has its address'
    $route = Get-NetRoute -DestinationPrefix '10.99.0.0/24' -ErrorAction SilentlyContinue
    Assert ($null -ne $route) 'the tunnel route exists'

    $status = Invoke-Client '--json', 'status'
    Assert ($status.Out -match $tunnel) 'the connection shows in the status'

    $disconnect = Invoke-Client '--json', 'disconnect', $tunnel, '--tunnel'
    Assert (-not ($disconnect.Err -match '"(error|kind)"')) 'the user can disconnect'
    Start-Sleep -Seconds 2
    $address = Get-NetIPAddress -IPAddress '10.99.0.2' -ErrorAction SilentlyContinue
    Assert ($null -eq $address) 'the tunnel interface is gone'
    Write-Host 'Windows smoke test passed.'
}
catch {
    Write-Host "::error::$_"
    Show-Logs
    exit 1
}
