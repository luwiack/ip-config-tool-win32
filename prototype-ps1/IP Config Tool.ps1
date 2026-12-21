# Requires PowerShell 5.1 on Windows

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
    $scriptPath = $PSCommandPath
    if ([string]::IsNullOrWhiteSpace($scriptPath)) {
        $scriptPath = $MyInvocation.MyCommand.Definition
    }

    if (-not [string]::IsNullOrWhiteSpace($scriptPath)) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = (Get-Process -Id $PID).Path
        $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$scriptPath`""
        $psi.Verb = "runas"
        $psi.UseShellExecute = $true

        try {
            [void][System.Diagnostics.Process]::Start($psi)
        }
        catch {
            [System.Windows.Forms.MessageBox]::Show(
                "Nie udało się uruchomić programu z uprawnieniami administratora.",
                "UAC",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
        }
    }
    exit
}

function Test-IPv4Address {
    param([Parameter(Mandatory)][string]$Address)

    $parts = $Address.Trim().Split('.')
    if ($parts.Count -ne 4) { return $false }

    foreach ($part in $parts) {
        [int]$number = 0
        if (-not [int]::TryParse($part, [ref]$number) -or $number -lt 0 -or $number -gt 255) {
            return $false
        }
    }

    $ip = $null
    $parsed = [System.Net.IPAddress]::TryParse($Address, [ref]$ip)
    return ($parsed -and $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork)
}

function Convert-MaskToPrefixLength {
    param([Parameter(Mandatory)][string]$Mask)

    if (-not (Test-IPv4Address -Address $Mask)) {
        throw "Nieprawidłowa maska: $Mask"
    }

    $octets = $Mask.Trim().Split('.')
    $binary = ''
    foreach ($octet in $octets) {
        $binary += [Convert]::ToString([int]$octet, 2).PadLeft(8, '0')
    }

    if ($binary -notmatch '^1*0*$') {
        throw "Maska nie jest ciągła: $Mask"
    }

    return ($binary -replace '0', '').Length
}

function Convert-PrefixLengthToMask {
    param([ValidateRange(0, 32)][int]$PrefixLength)

    $maskUint = if ($PrefixLength -eq 0) {
        [uint32]0
    }
    else {
        ([uint32]::MaxValue) -shl (32 - $PrefixLength)
    }

    $bytes = [BitConverter]::GetBytes($maskUint)
    [Array]::Reverse($bytes)
    return ($bytes -join '.')
}

function Test-IPv4InSubnet {
    param(
        [Parameter(Mandatory)][string]$Address,
        [Parameter(Mandatory)][string]$Gateway,
        [Parameter(Mandatory)][int]$PrefixLength
    )

    $addressBytes = ([System.Net.IPAddress]::Parse($Address)).GetAddressBytes()
    $gatewayBytes = ([System.Net.IPAddress]::Parse($Gateway)).GetAddressBytes()
    $fullBytes = [math]::Floor($PrefixLength / 8)
    $remainingBits = $PrefixLength % 8

    for ($i = 0; $i -lt $fullBytes; $i++) {
        if ($addressBytes[$i] -ne $gatewayBytes[$i]) { return $false }
    }

    if ($remainingBits -gt 0) {
        $mask = (0xff -shl (8 - $remainingBits)) -band 0xff
        if (($addressBytes[$fullBytes] -band $mask) -ne ($gatewayBytes[$fullBytes] -band $mask)) {
            return $false
        }
    }

    return $true
}

function Test-AdapterVlanSupport {
    param([Parameter(Mandatory)][string]$InterfaceAlias)

    $adapter = Get-NetAdapter -Name $InterfaceAlias -ErrorAction SilentlyContinue
    if (-not $adapter) {
        return [PSCustomObject]@{
            Supported = $false
            Mode      = 'NotFound'
            Property  = $null
            VmAdapter = $null
            Current   = $null
        }
    }

    $props = Get-NetAdapterAdvancedProperty -Name $InterfaceAlias -ErrorAction SilentlyContinue
    $vlanProp = $props |
        Where-Object {
            $_.DisplayName -match '(?i)\bvlan\s*id\b|802\.1q\s*vlan' -or
            $_.RegistryKeyword -match '(?i)^vlanid$'
        } |
        Select-Object -First 1

    if ($vlanProp) {
        return [PSCustomObject]@{
            Supported = $true
            Mode      = 'AdvancedProperty'
            Property  = $vlanProp
            VmAdapter = $null
            Current   = [string]$vlanProp.DisplayValue
        }
    }

    $vmNic = Get-VMNetworkAdapter -ManagementOS -SwitchName * -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $InterfaceAlias -or $_.SwitchName -eq $InterfaceAlias } |
        Select-Object -First 1

    if ($vmNic) {
        $vlanCfg = Get-VMNetworkAdapterVlan -VMNetworkAdapter $vmNic -ErrorAction SilentlyContinue
        $current = if ($vlanCfg -and $vlanCfg.OperationMode -eq 'Access') {
            [string]$vlanCfg.AccessVlanId
        }
        elseif ($vlanCfg) {
            [string]$vlanCfg.OperationMode
        }
        else {
            'Nieznany'
        }

        return [PSCustomObject]@{
            Supported = $true
            Mode      = 'HyperV'
            Property  = $vlanCfg
            VmAdapter = $vmNic
            Current   = $current
        }
    }

    return [PSCustomObject]@{
        Supported = $false
        Mode      = 'None'
        Property  = $null
        VmAdapter = $null
        Current   = $null
    }
}

function Set-AdapterVlan {
    param(
        [Parameter(Mandatory)][string]$InterfaceAlias,
        [Parameter(Mandatory)][string]$RawValue
    )

    $info = Test-AdapterVlanSupport -InterfaceAlias $InterfaceAlias
    if (-not $info.Supported) {
        throw "Karta '$InterfaceAlias' nie udostępnia konfiguracji VLAN."
    }

    $raw = $RawValue.Trim()
    $disableVlan = $raw -match '^(0|off|none|disable)$'
    [int]$vlanId = 0

    if (-not $disableVlan) {
        if (-not [int]::TryParse($raw, [ref]$vlanId) -or $vlanId -lt 1 -or $vlanId -gt 4094) {
            throw "Nieprawidłowy numer VLAN. Dozwolony zakres to 1-4094 lub 0."
        }
    }

    switch ($info.Mode) {
        'AdvancedProperty' {
            $prop = $info.Property
            if ($disableVlan) {
                $validValues = @($prop.ValidDisplayValues)
                $target = if ($validValues -contains '0') { '0' }
                          elseif ($validValues -contains 'Disabled') { 'Disabled' }
                          elseif ($validValues -contains 'None') { 'None' }
                          elseif ($validValues -contains 'Off') { 'Off' }
                          else { '0' }

                Set-NetAdapterAdvancedProperty -Name $InterfaceAlias `
                    -RegistryKeyword $prop.RegistryKeyword `
                    -DisplayValue $target -ErrorAction Stop
            }
            else {
                Set-NetAdapterAdvancedProperty -Name $InterfaceAlias `
                    -RegistryKeyword $prop.RegistryKeyword `
                    -DisplayValue ([string]$vlanId) -ErrorAction Stop
            }
        }
        'HyperV' {
            if ($disableVlan) {
                Set-VMNetworkAdapterVlan -VMNetworkAdapter $info.VmAdapter -Untagged -ErrorAction Stop
            }
            else {
                Set-VMNetworkAdapterVlan -VMNetworkAdapter $info.VmAdapter `
                    -Access -VlanId $vlanId -ErrorAction Stop
            }
        }
    }
}

$form = New-Object System.Windows.Forms.Form
$form.Text = "IP Config Tool (Multi-IP)"
$form.Size = New-Object System.Drawing.Size(500, 575)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9)

$lblAdapter = New-Object System.Windows.Forms.Label
$lblAdapter.Text = "Karta sieciowa:"
$lblAdapter.Location = New-Object System.Drawing.Point(15, 15)
$lblAdapter.AutoSize = $true
$form.Controls.Add($lblAdapter)

$cmbAdapter = New-Object System.Windows.Forms.ComboBox
$cmbAdapter.Location = New-Object System.Drawing.Point(15, 36)
$cmbAdapter.Size = New-Object System.Drawing.Size(365, 25)
$cmbAdapter.DropDownStyle = "DropDownList"
$form.Controls.Add($cmbAdapter)

$btnRefresh = New-Object System.Windows.Forms.Button
$btnRefresh.Text = "Odśwież"
$btnRefresh.Location = New-Object System.Drawing.Point(390, 35)
$btnRefresh.Size = New-Object System.Drawing.Size(80, 26)
$form.Controls.Add($btnRefresh)

$lblCurrent = New-Object System.Windows.Forms.Label
$lblCurrent.Text = "Tryb / status: -"
$lblCurrent.Location = New-Object System.Drawing.Point(15, 68)
$lblCurrent.Size = New-Object System.Drawing.Size(455, 32)
$lblCurrent.ForeColor = [System.Drawing.Color]::DimGray
$form.Controls.Add($lblCurrent)

$grpIP = New-Object System.Windows.Forms.GroupBox
$grpIP.Text = "Adresy IP na karcie (pierwszy = główny)"
$grpIP.Location = New-Object System.Drawing.Point(15, 105)
$grpIP.Size = New-Object System.Drawing.Size(455, 200)
$form.Controls.Add($grpIP)

$lblIP = New-Object System.Windows.Forms.Label
$lblIP.Text = "Adres IP:"
$lblIP.Location = New-Object System.Drawing.Point(12, 24)
$lblIP.AutoSize = $true
$grpIP.Controls.Add($lblIP)

$txtIP = New-Object System.Windows.Forms.TextBox
$txtIP.Location = New-Object System.Drawing.Point(12, 43)
$txtIP.Size = New-Object System.Drawing.Size(155, 24)
$txtIP.Text = "192.168.4.205"
$grpIP.Controls.Add($txtIP)

$lblMask = New-Object System.Windows.Forms.Label
$lblMask.Text = "Maska podsieci:"
$lblMask.Location = New-Object System.Drawing.Point(178, 24)
$lblMask.AutoSize = $true
$grpIP.Controls.Add($lblMask)

$txtMask = New-Object System.Windows.Forms.TextBox
$txtMask.Location = New-Object System.Drawing.Point(178, 43)
$txtMask.Size = New-Object System.Drawing.Size(145, 24)
$txtMask.Text = "255.255.254.0"
$grpIP.Controls.Add($txtMask)

$btnAddIP = New-Object System.Windows.Forms.Button
$btnAddIP.Text = "Dodaj"
$btnAddIP.Location = New-Object System.Drawing.Point(333, 42)
$btnAddIP.Size = New-Object System.Drawing.Size(55, 26)
$grpIP.Controls.Add($btnAddIP)

$btnRemoveIP = New-Object System.Windows.Forms.Button
$btnRemoveIP.Text = "Usuń"
$btnRemoveIP.Location = New-Object System.Drawing.Point(392, 42)
$btnRemoveIP.Size = New-Object System.Drawing.Size(52, 26)
$grpIP.Controls.Add($btnRemoveIP)

$lstIPs = New-Object System.Windows.Forms.ListBox
$lstIPs.Location = New-Object System.Drawing.Point(12, 76)
$lstIPs.Size = New-Object System.Drawing.Size(432, 86)
$grpIP.Controls.Add($lstIPs)

$btnLoadCurrent = New-Object System.Windows.Forms.Button
$btnLoadCurrent.Text = "Wczytaj aktualne z karty"
$btnLoadCurrent.Location = New-Object System.Drawing.Point(12, 167)
$btnLoadCurrent.Size = New-Object System.Drawing.Size(170, 25)
$grpIP.Controls.Add($btnLoadCurrent)

$btnClearList = New-Object System.Windows.Forms.Button
$btnClearList.Text = "Wyczyść listę"
$btnClearList.Location = New-Object System.Drawing.Point(190, 167)
$btnClearList.Size = New-Object System.Drawing.Size(110, 25)
$grpIP.Controls.Add($btnClearList)

$lblGW = New-Object System.Windows.Forms.Label
$lblGW.Text = "Brama domyślna (opcjonalnie):"
$lblGW.Location = New-Object System.Drawing.Point(15, 316)
$lblGW.AutoSize = $true
$form.Controls.Add($lblGW)

$txtGW = New-Object System.Windows.Forms.TextBox
$txtGW.Location = New-Object System.Drawing.Point(15, 337)
$txtGW.Size = New-Object System.Drawing.Size(215, 24)
$form.Controls.Add($txtGW)

$lblDNS = New-Object System.Windows.Forms.Label
$lblDNS.Text = "DNS (opcjonalnie, po przecinku):"
$lblDNS.Location = New-Object System.Drawing.Point(255, 316)
$lblDNS.AutoSize = $true
$form.Controls.Add($lblDNS)

$txtDNS = New-Object System.Windows.Forms.TextBox
$txtDNS.Location = New-Object System.Drawing.Point(255, 337)
$txtDNS.Size = New-Object System.Drawing.Size(215, 24)
$form.Controls.Add($txtDNS)

$lblVlan = New-Object System.Windows.Forms.Label
$lblVlan.Text = "VLAN:"
$lblVlan.Location = New-Object System.Drawing.Point(15, 368)
$lblVlan.AutoSize = $true
$form.Controls.Add($lblVlan)

$txtVlan = New-Object System.Windows.Forms.TextBox
$txtVlan.Location = New-Object System.Drawing.Point(60, 365)
$txtVlan.Size = New-Object System.Drawing.Size(80, 24)
$txtVlan.Enabled = $false
$form.Controls.Add($txtVlan)

$btnSetVlan = New-Object System.Windows.Forms.Button
$btnSetVlan.Text = "Ustaw VLAN"
$btnSetVlan.Location = New-Object System.Drawing.Point(150, 363)
$btnSetVlan.Size = New-Object System.Drawing.Size(120, 26)
$btnSetVlan.Enabled = $false
$form.Controls.Add($btnSetVlan)

$lblVlanHint = New-Object System.Windows.Forms.Label
$lblVlanHint.Text = "ID 1-4094; 0 wyłącza"
$lblVlanHint.Location = New-Object System.Drawing.Point(280, 368)
$lblVlanHint.AutoSize = $true
$lblVlanHint.ForeColor = [System.Drawing.Color]::DimGray
$form.Controls.Add($lblVlanHint)

$btnSetStatic = New-Object System.Windows.Forms.Button
$btnSetStatic.Text = "Ustaw statyczne IP"
$btnSetStatic.Location = New-Object System.Drawing.Point(15, 399)
$btnSetStatic.Size = New-Object System.Drawing.Size(220, 34)
$btnSetStatic.BackColor = [System.Drawing.Color]::FromArgb(0, 120, 215)
$btnSetStatic.ForeColor = [System.Drawing.Color]::White
$btnSetStatic.FlatStyle = "Flat"
$form.Controls.Add($btnSetStatic)

$btnSetDHCP = New-Object System.Windows.Forms.Button
$btnSetDHCP.Text = "Ustaw DHCP"
$btnSetDHCP.Location = New-Object System.Drawing.Point(250, 399)
$btnSetDHCP.Size = New-Object System.Drawing.Size(220, 34)
$form.Controls.Add($btnSetDHCP)

$txtLog = New-Object System.Windows.Forms.TextBox
$txtLog.Location = New-Object System.Drawing.Point(15, 445)
$txtLog.Size = New-Object System.Drawing.Size(455, 88)
$txtLog.Multiline = $true
$txtLog.ScrollBars = "Vertical"
$txtLog.ReadOnly = $true
$txtLog.BackColor = [System.Drawing.Color]::White
$form.Controls.Add($txtLog)

function Write-Log {
    param([Parameter(Mandatory)][string]$Msg)
    $time = (Get-Date).ToString("HH:mm:ss")
    $txtLog.AppendText("[$time] $Msg`r`n")
}

function Load-Adapters {
    $cmbAdapter.Items.Clear()
    $adapters = Get-NetAdapter -ErrorAction Stop |
        Sort-Object Status, Name

    foreach ($adapter in $adapters) {
        [void]$cmbAdapter.Items.Add(
            "$($adapter.Name) [$($adapter.Status)] - $($adapter.InterfaceDescription)"
        )
    }

    if ($cmbAdapter.Items.Count -gt 0) {
        $cmbAdapter.SelectedIndex = 0
    }
}

function Get-SelectedAdapterName {
    if ($null -eq $cmbAdapter.SelectedItem) { return $null }
    return ($cmbAdapter.SelectedItem.ToString() -split ' \[')[0]
}

function Sync-AdapterConfigToUI {
    $name = Get-SelectedAdapterName
    if (-not $name) { return }

    $lstIPs.Items.Clear()
    $txtGW.Text = ""
    $txtDNS.Text = ""

    try {
        $vlanInfo = Test-AdapterVlanSupport -InterfaceAlias $name
        $txtVlan.Enabled = $vlanInfo.Supported
        $btnSetVlan.Enabled = $vlanInfo.Supported
        $txtVlan.Text = if ($vlanInfo.Supported) { [string]$vlanInfo.Current } else { "" }

        $ipIf = Get-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $dhcpState = if ($ipIf) { ($ipIf | Select-Object -First 1).Dhcp.ToString() } else { "Nieznany" }

        $ipObjects = Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Where-Object { $_.IPAddress -notlike "169.254.*" } |
            Sort-Object @{ Expression = { $_.SkipAsSource }; Ascending = $true }, IPAddress

        foreach ($ipObject in $ipObjects) {
            $mask = Convert-PrefixLengthToMask -PrefixLength $ipObject.PrefixLength
            $entry = "$($ipObject.IPAddress)/$($ipObject.PrefixLength) ($mask)"
            if (-not $lstIPs.Items.Contains($entry)) {
                [void]$lstIPs.Items.Add($entry)
            }
        }

        $route = Get-NetRoute -InterfaceAlias $name -DestinationPrefix "0.0.0.0/0" `
            -ErrorAction SilentlyContinue |
            Sort-Object RouteMetric |
            Select-Object -First 1

        if ($route) { $txtGW.Text = [string]$route.NextHop }

        $dns = Get-DnsClientServerAddress -InterfaceAlias $name -AddressFamily IPv4 `
            -ErrorAction SilentlyContinue |
            Select-Object -First 1

        if ($dns -and $dns.ServerAddresses) {
            $txtDNS.Text = ($dns.ServerAddresses -join ", ")
        }

        $vlanText = if ($vlanInfo.Supported) { " | VLAN: $($vlanInfo.Current)" } else { " | VLAN: brak" }
        $lblCurrent.Text = "Karta: $name | DHCP: $dhcpState | Adresów IPv4: $($lstIPs.Items.Count)$vlanText"
    }
    catch {
        $lblCurrent.Text = "Błąd odczytu konfiguracji dla: $name"
        Write-Log "Błąd odczytu '$name': $($_.Exception.Message)"
    }
}

$cmbAdapter.Add_SelectedIndexChanged({ Sync-AdapterConfigToUI })
$btnRefresh.Add_Click({
    try {
        Load-Adapters
        Write-Log "Odświeżono listę kart sieciowych."
    }
    catch {
        Write-Log "BŁĄD odświeżania: $($_.Exception.Message)"
    }
})
$btnLoadCurrent.Add_Click({
    Sync-AdapterConfigToUI
    Write-Log "Wczytano aktualne adresy z karty."
})
$btnClearList.Add_Click({
    $lstIPs.Items.Clear()
    Write-Log "Wyczyszczono listę adresów w oknie."
})

$btnSetVlan.Add_Click({
    $name = Get-SelectedAdapterName
    if (-not $name) { return }

    try {
        Set-AdapterVlan -InterfaceAlias $name -RawValue $txtVlan.Text
        Write-Log "Zmieniono VLAN na karcie '$name'."
        Start-Sleep -Milliseconds 500
        Sync-AdapterConfigToUI
    }
    catch {
        Write-Log "BŁĄD VLAN: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show(
            $_.Exception.Message,
            "Błąd VLAN",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    }
})

$btnAddIP.Add_Click({
    $ip = $txtIP.Text.Trim()
    $mask = $txtMask.Text.Trim()

    if (-not (Test-IPv4Address -Address $ip)) {
        [System.Windows.Forms.MessageBox]::Show(
            "Podaj poprawny adres IPv4.",
            "Błąd",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    try {
        $prefix = Convert-MaskToPrefixLength -Mask $mask
        $entry = "$ip/$prefix ($mask)"
        if (-not $lstIPs.Items.Contains($entry)) {
            [void]$lstIPs.Items.Add($entry)
        }
    }
    catch {
        [System.Windows.Forms.MessageBox]::Show(
            $_.Exception.Message,
            "Błąd maski",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
    }
})

$btnRemoveIP.Add_Click({
    if ($lstIPs.SelectedIndex -ge 0) {
        $lstIPs.Items.RemoveAt($lstIPs.SelectedIndex)
    }
})

$btnSetStatic.Add_Click({
    $name = Get-SelectedAdapterName
    if (-not $name) { return }

    if ($lstIPs.Items.Count -eq 0) {
        $ip = $txtIP.Text.Trim()
        $mask = $txtMask.Text.Trim()

        if ((-not [string]::IsNullOrWhiteSpace($ip)) -and
            (-not [string]::IsNullOrWhiteSpace($mask))) {
            if (-not (Test-IPv4Address -Address $ip)) {
                [System.Windows.Forms.MessageBox]::Show(
                    "Podaj poprawny adres IPv4.",
                    "Błąd",
                    [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) | Out-Null
                return
            }

            try {
                $prefix = Convert-MaskToPrefixLength -Mask $mask
                [void]$lstIPs.Items.Add("$ip/$prefix ($mask)")
            }
            catch {
                [System.Windows.Forms.MessageBox]::Show(
                    $_.Exception.Message,
                    "Błąd",
                    [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) | Out-Null
                return
            }
        }
        else {
            [System.Windows.Forms.MessageBox]::Show(
                "Dodaj co najmniej jeden adres IP.",
                "Uwaga",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
            return
        }
    }

    $addresses = @()
    $prefixLength = 0
    for ($i = 0; $i -lt $lstIPs.Items.Count; $i++) {
        $item = $lstIPs.Items[$i].ToString()
        $parts = $item.Split('/')
        $ip = $parts[0]
        $prefix = [int]($parts[1].Split(' ')[0])

        if (-not (Test-IPv4Address -Address $ip) -or $prefix -lt 0 -or $prefix -gt 32) {
            [System.Windows.Forms.MessageBox]::Show(
                "Lista zawiera nieprawidłowy adres lub prefiks.",
                "Błąd",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
            return
        }

        $addresses += [PSCustomObject]@{ IPAddress = $ip; PrefixLength = $prefix }
        if ($i -eq 0) { $prefixLength = $prefix }
    }

    $gateway = $txtGW.Text.Trim()
    if ($gateway -ne '') {
        if (-not (Test-IPv4Address -Address $gateway)) {
            [System.Windows.Forms.MessageBox]::Show(
                "Podaj poprawną bramę domyślną IPv4.",
                "Błąd",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
            return
        }

        if (-not (Test-IPv4InSubnet -Address $addresses[0].IPAddress `
                -Gateway $gateway -PrefixLength $prefixLength)) {
            [System.Windows.Forms.MessageBox]::Show(
                "Brama domyślna musi należeć do tej samej podsieci co pierwszy adres IP.",
                "Błąd bramy",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Warning
            ) | Out-Null
            return
        }
    }

    $dnsList = @()
    if ($txtDNS.Text.Trim() -ne '') {
        $dnsList = $txtDNS.Text.Split(',') |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -ne '' }

        foreach ($dnsAddress in $dnsList) {
            if (-not (Test-IPv4Address -Address $dnsAddress)) {
                [System.Windows.Forms.MessageBox]::Show(
                    "Podaj poprawne adresy DNS IPv4 rozdzielone przecinkami.",
                    "Błąd",
                    [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Warning
                ) | Out-Null
                return
            }
        }
    }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Zmienić konfigurację IP na karcie '$name'? Istniejące konfiguracje IPv4 zostaną zastąpione.",
        "Potwierdzenie",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )
    if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    $oldAddresses = @(Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 `
        -ErrorAction SilentlyContinue)
    $oldRoutes = @(Get-NetRoute -InterfaceAlias $name -DestinationPrefix "0.0.0.0/0" `
        -ErrorAction SilentlyContinue)
    $oldDhcp = (Get-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 `
        -ErrorAction SilentlyContinue | Select-Object -First 1).Dhcp
    $oldDns = Get-DnsClientServerAddress -InterfaceAlias $name -AddressFamily IPv4 `
        -ErrorAction SilentlyContinue |
        Select-Object -First 1 -ExpandProperty ServerAddresses

    try {
        Set-NetIPInterface -InterfaceAlias $name -Dhcp Disabled -ErrorAction Stop
        Get-NetRoute -InterfaceAlias $name -DestinationPrefix "0.0.0.0/0" `
            -ErrorAction SilentlyContinue |
            Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue

        for ($i = 0; $i -lt $addresses.Count; $i++) {
            $address = $addresses[$i]
            if ($i -eq 0 -and $gateway -ne '') {
                New-NetIPAddress -InterfaceAlias $name `
                    -IPAddress $address.IPAddress `
                    -PrefixLength $address.PrefixLength `
                    -DefaultGateway $gateway -ErrorAction Stop | Out-Null
                Write-Log "Ustawiono główne IP: $($address.IPAddress)/$($address.PrefixLength), brama: $gateway"
            }
            elseif ($i -eq 0) {
                New-NetIPAddress -InterfaceAlias $name `
                    -IPAddress $address.IPAddress `
                    -PrefixLength $address.PrefixLength -ErrorAction Stop | Out-Null
                Write-Log "Ustawiono główne IP: $($address.IPAddress)/$($address.PrefixLength)"
            }
            else {
                New-NetIPAddress -InterfaceAlias $name `
                    -IPAddress $address.IPAddress `
                    -PrefixLength $address.PrefixLength `
                    -SkipAsSource $true -ErrorAction Stop | Out-Null
                Write-Log "Dodano dodatkowe IP: $($address.IPAddress)/$($address.PrefixLength)"
            }
        }

        Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 `
            -ErrorAction SilentlyContinue |
            Where-Object {
                $_.IPAddress -notlike "169.254.*" -and
                -not ($addresses.IPAddress -contains $_.IPAddress)
            } |
            Remove-NetIPAddress -Confirm:$false -ErrorAction Stop

        if ($dnsList.Count -gt 0) {
            Set-DnsClientServerAddress -InterfaceAlias $name `
                -ServerAddresses $dnsList -ErrorAction Stop
            Write-Log "Ustawiono DNS: $($dnsList -join ', ')"
        }

        Sync-AdapterConfigToUI
    }
    catch {
        Write-Log "BŁĄD: $($_.Exception.Message)"

        try {
            Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 `
                -ErrorAction SilentlyContinue |
                Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
            Get-NetRoute -InterfaceAlias $name -DestinationPrefix "0.0.0.0/0" `
                -ErrorAction SilentlyContinue |
                Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue

            foreach ($oldAddress in $oldAddresses) {
                if ($oldAddress.IPAddress -notlike "169.254.*") {
                    New-NetIPAddress -InterfaceAlias $name `
                        -IPAddress $oldAddress.IPAddress `
                        -PrefixLength $oldAddress.PrefixLength `
                        -ErrorAction SilentlyContinue | Out-Null
                }
            }

            foreach ($oldRoute in $oldRoutes) {
                if ($oldRoute.NextHop -and $oldRoute.NextHop -ne '0.0.0.0') {
                    New-NetRoute -InterfaceAlias $name `
                        -DestinationPrefix "0.0.0.0/0" `
                        -NextHop $oldRoute.NextHop `
                        -RouteMetric $oldRoute.RouteMetric `
                        -ErrorAction SilentlyContinue | Out-Null
                }
            }

            if ($oldDns -and $oldDns.Count -gt 0) {
                Set-DnsClientServerAddress -InterfaceAlias $name `
                    -ServerAddresses $oldDns -ErrorAction SilentlyContinue
            }
            elseif ($oldDhcp -eq 'Enabled') {
                Set-DnsClientServerAddress -InterfaceAlias $name `
                    -ResetServerAddresses -ErrorAction SilentlyContinue
            }

            if ($oldDhcp -eq 'Enabled') {
                Set-NetIPInterface -InterfaceAlias $name -Dhcp Enabled -ErrorAction SilentlyContinue
            }
            else {
                Set-NetIPInterface -InterfaceAlias $name -Dhcp Disabled -ErrorAction SilentlyContinue
            }
            Write-Log "Próbowano przywrócić poprzednią konfigurację."
        }
        catch {
            Write-Log "Błąd przy przywracaniu konfiguracji: $($_.Exception.Message)"
        }

        [System.Windows.Forms.MessageBox]::Show(
            $_.Exception.Message,
            "Błąd konfiguracji",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    }
})

$btnSetDHCP.Add_Click({
    $name = Get-SelectedAdapterName
    if (-not $name) { return }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Przełączyć kartę '$name' na DHCP?",
        "Potwierdzenie",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) { return }

    try {
        Set-NetIPInterface -InterfaceAlias $name -Dhcp Enabled -ErrorAction Stop
        Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 `
            -ErrorAction SilentlyContinue |
            Where-Object {
                $_.PrefixOrigin -eq 'Manual' -and
                $_.IPAddress -notlike "169.254.*"
            } |
            Remove-NetIPAddress -Confirm:$false -ErrorAction Stop
        Set-DnsClientServerAddress -InterfaceAlias $name `
            -ResetServerAddresses -ErrorAction Stop

        Write-Log "Przełączono kartę '$name' na DHCP (IP + DNS)."
        Start-Sleep -Milliseconds 800
        Sync-AdapterConfigToUI
    }
    catch {
        Write-Log "BŁĄD DHCP: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show(
            $_.Exception.Message,
            "Błąd DHCP",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Error
        ) | Out-Null
    }
})

try {
    Load-Adapters
    Write-Log "Gotowe. Wybierz kartę, aby wczytać jej konfigurację."
}
catch {
    [System.Windows.Forms.MessageBox]::Show(
        "Nie udało się wykryć kart sieciowych: $($_.Exception.Message)",
        "Błąd",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error
    ) | Out-Null
}

[void]$form.ShowDialog()
