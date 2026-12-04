#Requires -Version 7.0
<#
.SYNOPSIS
    Creates a Linux VM with a virtual TPM on a remote Hyper-V server, as an extra "on-prem" host for
    the SPIFFE lab (docs/spiffe-onprem.md, "Adding a Hyper-V host").

.DESCRIPTION
    Everything runs over PowerShell remoting with the credentials you enter. The script:
      - asks which virtual switch, and optionally which VLAN, the VM goes on (or takes -SwitchName / -VlanId)
      - shows the resolved specification and asks before creating anything
      - creates a Generation 2 VM: Secure Boot with the "Microsoft UEFI Certificate Authority" template
        (needed for Linux), a local key protector and a virtual TPM, checkpoints off, the ISO attached
        and first in the boot order
      - starts it, and prints what to do next

    You then install Ubuntu Server 24.04 from the Hyper-V console, and register the VM with the lab:
      .\Configure\Deploy-SpiffeLab.ps1 -RegisterHost <name> -Address <ip>
    which reads the VM's TPM endorsement key, records it in the lab's source of record and provisions
    the host. Registration, not this script, is what makes the VM trusted.

    Modes:
      (default)        create the VM
      -FinishInstall   after Ubuntu is installed: eject the ISO, boot from disk, show the VM's address
      -ShowAddress     show the VM's IPv4 address (needs linux-cloud-tools-virtual in the guest)

    Prerequisites, done once by you:
      - On the Hyper-V server: Enable-PSRemoting
      - On this PC, if neither machine is in a domain (elevated PowerShell):
          Set-Item WSMan:\localhost\Client\TrustedHosts -Value <server> -Concatenate
      - The Ubuntu Server 24.04 ISO, on the server or on this PC (it is copied over if needed)

    Nothing environment-specific is stored in the repository: the server, switch and VLAN are
    discovered or passed on the command line.

.EXAMPLE
    .\Configure\New-HyperVLabHost.ps1 -ComputerName hv01 -IsoPath D:\ISO\ubuntu-24.04-live-server-amd64.iso

.EXAMPLE
    .\Configure\New-HyperVLabHost.ps1 -ComputerName hv01 -IsoPath D:\ISO\ubuntu.iso -SwitchName "External" -VlanId 5

.EXAMPLE
    .\Configure\New-HyperVLabHost.ps1 -ComputerName hv01 -VMName hyperv1 -FinishInstall
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = "High", DefaultParameterSetName = "Create")]
param(
    # The Hyper-V server, by name or address.
    [Parameter(Mandatory)]
    [string] $ComputerName,
    # Administrator on the Hyper-V server. Prompted for when omitted.
    [pscredential] $Credential,
    # The Ubuntu Server ISO: a path on the Hyper-V server, or on this PC (then it is copied over).
    [Parameter(Mandatory, ParameterSetName = "Create")]
    [string] $IsoPath,
    # The VM's name in Hyper-V: your own naming convention (it also names the VHDX file).
    [ValidatePattern('^[^\\/:*?"<>|]{1,100}$', ErrorMessage = 'A Hyper-V VM name: up to 100 characters, none of \ / : * ? " < > |')]
    [string] $VMName = "hyperv1",
    # The guest's host name (set it when installing Ubuntu) and its name in the lab's source of record.
    # Defaults to -VMName in lowercase, with anything but letters, digits and hyphens turned into hyphens.
    [ValidatePattern('(?-i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$', ErrorMessage = 'A lowercase host name: letters, digits and hyphens, not starting or ending with a hyphen, at most 63 characters.')]
    [string] $HostName,
    # Skips the switch prompt.
    [Parameter(ParameterSetName = "Create")]
    [string] $SwitchName,
    # Skips the VLAN prompt. 0 means untagged.
    [Parameter(ParameterSetName = "Create")]
    [ValidateRange(0, 4094)]
    [int] $VlanId,
    [Parameter(ParameterSetName = "Create")]
    [ValidateRange(1, 16)]
    [int] $ProcessorCount = 2,
    [Parameter(ParameterSetName = "Create")]
    [ValidateRange(2, 64)]
    [int] $MemoryGB = 4,
    [Parameter(ParameterSetName = "Create")]
    [ValidateRange(16, 512)]
    [int] $DiskGB = 32,
    # A folder on the server for the VM's configuration and disk. Defaults to the server's Hyper-V folders.
    [Parameter(ParameterSetName = "Create")]
    [string] $Path,
    # The lab's SSH public key, printed so you can add it to the guest.
    [string] $SshPublicKeyPath = (Join-Path $HOME ".ssh/poc-spiffe-lab_ed25519.pub"),
    [Parameter(Mandatory, ParameterSetName = "Finish")]
    [switch] $FinishInstall,
    [Parameter(Mandatory, ParameterSetName = "Address")]
    [switch] $ShowAddress
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not $HostName) {
    $HostName = ($VMName.ToLowerInvariant() -replace '[^a-z0-9-]+', '-' -replace '-{2,}', '-').Trim('-')
    if ($HostName.Length -gt 63) { $HostName = $HostName.Substring(0, 63).TrimEnd('-') }
    if ($HostName -cnotmatch '(?-i)^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$') { throw "Cannot make a host name from the VM name '$VMName'. Pass -HostName." }
}

if (-not $Credential) { $Credential = Get-Credential -Message "Administrator on the Hyper-V server $ComputerName" }
# Prompts are skipped when PowerShell was started with -NonInteractive (or there is no console).
$interactive = [Environment]::UserInteractive -and -not ([Environment]::GetCommandLineArgs() | Where-Object { $_ -like '-NonI*' })

function Get-GuestAddress([System.Management.Automation.Runspaces.PSSession] $Session, [string] $Name) {
    Invoke-Command -Session $Session -ArgumentList $Name {
        param($n)
        @(Get-VMNetworkAdapter -VMName $n | ForEach-Object IPAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notlike '169.254.*' })
    }
}

function Write-NextSteps([string] $Address) {
    $addr = if ($Address) { $Address } else { "<the VM's address>" }
    Write-Host "`nNext:" -ForegroundColor Cyan
    Write-Host "  1. Register the VM with the lab. This reads its TPM endorsement key, records it in the lab's"
    Write-Host "     source of record, then installs and provisions it:"
    Write-Host "       .\Configure\Deploy-SpiffeLab.ps1 -RegisterHost $HostName -Address $addr -SshUser <your Ubuntu user>"
}

$session = New-PSSession -ComputerName $ComputerName -Credential $Credential
try {
    $hasHyperV = Invoke-Command -Session $session { [bool] (Get-Command Get-VM -ErrorAction SilentlyContinue) }
    if (-not $hasHyperV) { throw "$ComputerName has no Hyper-V PowerShell module (is the Hyper-V role installed?)." }
    $exists = Invoke-Command -Session $session -ArgumentList $VMName { param($n) [bool] (Get-VM -Name $n -ErrorAction SilentlyContinue) }

    # -----------------------------------------------------------------------
    # -ShowAddress / -FinishInstall
    # -----------------------------------------------------------------------
    if ($PSCmdlet.ParameterSetName -ne "Create") {
        if (-not $exists) { throw "There is no VM named $VMName on $ComputerName." }
        if ($FinishInstall) {
            Invoke-Command -Session $session -ArgumentList $VMName {
                param($n)
                Get-VMDvdDrive -VMName $n | Set-VMDvdDrive -Path $null
                Set-VMFirmware -VMName $n -FirstBootDevice (Get-VMHardDiskDrive -VMName $n | Select-Object -First 1)
            }
            Write-Host "$VMName`: ISO ejected, boots from its disk." -ForegroundColor Green
        }
        $ips = @(Get-GuestAddress $session $VMName)
        if ($ips) { Write-Host "$VMName address: $($ips -join ', ')" -ForegroundColor Green }
        else {
            Write-Host "Hyper-V reports no IPv4 address for $VMName. In the guest: sudo apt install -y linux-cloud-tools-virtual," -ForegroundColor Yellow
            Write-Host "then try again, or read it with 'ip -4 addr' on the console." -ForegroundColor Yellow
        }
        Write-NextSteps $(if ($ips) { $ips[0] })
        return
    }

    # -----------------------------------------------------------------------
    # Create: discover the server's settings and switches
    # -----------------------------------------------------------------------
    if ($exists) { throw "A VM named $VMName already exists on $ComputerName. Pick another -VMName, or remove it yourself." }

    $server = Invoke-Command -Session $session {
        $h = Get-VMHost
        [pscustomobject] @{
            VmPath   = $h.VirtualMachinePath
            VhdPath  = $h.VirtualHardDiskPath
            Switches = @(Get-VMSwitch | Sort-Object @{ e = { if ($_.SwitchType -eq "External") { 0 } else { 1 } } }, Name | ForEach-Object {
                [pscustomobject] @{ Name = $_.Name; Type = "$($_.SwitchType)"; Adapter = "$($_.NetAdapterInterfaceDescription)" }
            })
        }
    }
    $switches = @($server.Switches)
    if (-not $switches) { throw "$ComputerName has no virtual switches. Create an External switch in Hyper-V Manager first." }

    if ($SwitchName) {
        $chosen = $switches | Where-Object Name -eq $SwitchName
        if (-not $chosen) { throw "No switch named '$SwitchName' on $ComputerName. It has: $(($switches | ForEach-Object Name) -join ', ')" }
    }
    elseif ($interactive) {
        Write-Host "`nVirtual switches on $ComputerName (the VM needs LAN and internet access):" -ForegroundColor Cyan
        for ($i = 0; $i -lt $switches.Count; $i++) {
            $s = $switches[$i]
            $note = if ($s.Type -eq "External") { $s.Adapter } else { "$($s.Type): no LAN or internet unless you route it" }
            Write-Host ("  [{0}] {1}  ({2})" -f ($i + 1), $s.Name, $note)
        }
        do {
            $answer = Read-Host "Switch number"
            $n = 0
        } until ([int]::TryParse($answer, [ref] $n) -and $n -ge 1 -and $n -le $switches.Count)
        $chosen = $switches[$n - 1]
    }
    else {
        $external = @($switches | Where-Object Type -eq "External")
        if ($external.Count -ne 1) { throw "Pass -SwitchName: there is no prompt in a non-interactive session and $($external.Count) External switches." }
        $chosen = $external[0]
    }
    if ($chosen.Type -ne "External") { Write-Warning "'$($chosen.Name)' is $($chosen.Type): the VM may not reach this PC, apt or the SPIRE server." }

    if (-not $PSBoundParameters.ContainsKey("VlanId")) {
        $VlanId = 0
        if ($interactive) {
            $used = @(Invoke-Command -Session $session -ArgumentList $chosen.Name {
                param($sw)
                Get-VM | Get-VMNetworkAdapter | Where-Object SwitchName -eq $sw | Get-VMNetworkAdapterVlan |
                    Where-Object OperationMode -eq "Access" | ForEach-Object AccessVlanId | Sort-Object -Unique
            })
            $hint = if ($used) { " (VLANs used by other VMs on this switch: $($used -join ', '))" } else { "" }
            do {
                $answer = Read-Host "VLAN ID, or Enter for none$hint"
                $n = 0
                $ok = (-not $answer) -or ([int]::TryParse($answer, [ref] $n) -and $n -ge 1 -and $n -le 4094)
            } until ($ok)
            if ($answer) { $VlanId = $n }
        }
    }

    # Paths on the server: joined as text, because Join-Path checks the drive exists on THIS PC.
    function Join-ServerPath([string] $Parent, [string] $Child) { $Parent.TrimEnd('\', '/') + '\' + $Child }
    $vmRoot  = if ($Path) { $Path } else { $server.VmPath }
    $vhdDir  = if ($Path) { Join-ServerPath $Path $VMName } else { $server.VhdPath }
    $vhdFile = Join-ServerPath $vhdDir "$VMName.vhdx"

    # The ISO: use it on the server if it is there, otherwise copy it from this PC next to the disk.
    $isoOnServer = Invoke-Command -Session $session -ArgumentList $IsoPath { param($p) Test-Path -LiteralPath $p -PathType Leaf }
    $isoTarget = $IsoPath
    $copyIso = $false
    if (-not $isoOnServer) {
        if (-not (Test-Path -LiteralPath $IsoPath -PathType Leaf)) { throw "The ISO '$IsoPath' is neither on $ComputerName nor on this PC." }
        $isoTarget = Join-ServerPath $vhdDir (Split-Path $IsoPath -Leaf)
        $copyIso = $true
    }

    Write-Host "`nVM to create on $ComputerName" -ForegroundColor Cyan
    $spec = [ordered] @{
        "Name"           = $VMName
        "Host name"      = "$HostName (the guest's host name and its name in the lab)"
        "Generation"     = "2, Secure Boot (Microsoft UEFI Certificate Authority), virtual TPM, local key protector"
        "vCPU"           = $ProcessorCount
        "Memory"         = "$MemoryGB GB, static"
        "Disk"           = "$DiskGB GB, dynamically expanding: $vhdFile"
        "Configuration"  = $vmRoot
        "ISO"            = $(if ($copyIso) { "$isoTarget (copied from this PC)" } else { $isoTarget })
        "Switch"         = "$($chosen.Name) ($($chosen.Type))"
        "VLAN"           = $(if ($VlanId -gt 0) { "$VlanId (access)" } else { "untagged" })
        "Checkpoints"    = "disabled (a restored checkpoint would roll back the TPM)"
        "Automatic start"= "off"
    }
    $spec.GetEnumerator() | ForEach-Object { Write-Host ("  {0,-16} {1}" -f $_.Key, $_.Value) }

    if (-not $PSCmdlet.ShouldProcess("$VMName on $ComputerName", "Create and start the VM")) { return }

    if ($copyIso) {
        Write-Host "Copying the ISO to $ComputerName (this can take a few minutes)..."
        Invoke-Command -Session $session -ArgumentList $vhdDir { param($d) New-Item -ItemType Directory -Force -Path $d | Out-Null }
        Copy-Item -LiteralPath $IsoPath -Destination $isoTarget -ToSession $session
    }

    $created = Invoke-Command -Session $session -ArgumentList $VMName, $vmRoot, $vhdFile, ([int64] $DiskGB * 1GB), ([int64] $MemoryGB * 1GB), $ProcessorCount, $chosen.Name, $VlanId, $isoTarget {
        param($n, $root, $vhd, $diskBytes, $memBytes, $cpu, $sw, $vlan, $iso)
        $ErrorActionPreference = "Stop"
        New-Item -ItemType Directory -Force -Path (Split-Path $vhd) | Out-Null
        $vm = New-VM -Name $n -Generation 2 -Path $root -MemoryStartupBytes $memBytes -NewVHDPath $vhd -NewVHDSizeBytes $diskBytes -SwitchName $sw
        Set-VM -VM $vm -ProcessorCount $cpu -StaticMemory -CheckpointType Disabled -AutomaticStartAction Nothing -AutomaticStopAction ShutDown
        Set-VMFirmware -VM $vm -EnableSecureBoot On -SecureBootTemplate MicrosoftUEFICertificateAuthority
        Set-VMKeyProtector -VM $vm -NewLocalKeyProtector
        Enable-VMTPM -VM $vm
        if ($vlan -gt 0) { Set-VMNetworkAdapterVlan -VM $vm -Access -VlanId $vlan }
        $dvd = Add-VMDvdDrive -VM $vm -Path $iso -Passthru
        Set-VMFirmware -VM $vm -FirstBootDevice $dvd
        Start-VM -VM $vm
        $vm = Get-VM -Name $n
        [pscustomobject] @{
            State = "$($vm.State)"
            Tpm   = (Get-VMSecurity -VM $vm).TpmEnabled
            Mac   = (Get-VMNetworkAdapter -VM $vm).MacAddress
        }
    }
    Write-Host "`n$VMName created and started: state $($created.State), TPM enabled $($created.Tpm), MAC $($created.Mac)." -ForegroundColor Green

    Write-Host "`nInstall Ubuntu Server from the Hyper-V console (Hyper-V Manager > Connect, or vmconnect $ComputerName "$VMName"):" -ForegroundColor Cyan
    Write-Host "  - host name $HostName; tick 'Install OpenSSH server'"
    Write-Host "  - after the first boot, in the guest:"
    Write-Host "      sudo apt update && sudo apt install -y linux-cloud-tools-virtual   # lets Hyper-V report the VM's address"
    if (Test-Path $SshPublicKeyPath) {
        $pub = (Get-Content $SshPublicKeyPath -Raw).Trim()
        Write-Host "      mkdir -p ~/.ssh && echo '$pub' >> ~/.ssh/authorized_keys   # the lab's SSH key"
    }
    else {
        Write-Host "      then add the lab's SSH public key ($SshPublicKeyPath; Deploy-SpiffeLab.ps1 creates it on its first run)"
    }
    Write-Host "      echo `"`$USER ALL=(ALL) NOPASSWD:ALL`" | sudo tee /etc/sudoers.d/90-spiffe-lab && sudo chmod 440 /etc/sudoers.d/90-spiffe-lab"
    Write-Host "        # passwordless sudo: the lab runs its steps as root over non-interactive SSH"
    Write-Host "  - when the installer asks you to remove the medium, run:"
    Write-Host "      .\Configure\New-HyperVLabHost.ps1 -ComputerName $ComputerName -VMName `"$VMName`" -FinishInstall"
    Write-NextSteps $null
}
finally {
    Remove-PSSession $session -ErrorAction SilentlyContinue
}
