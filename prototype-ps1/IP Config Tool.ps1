# --- Auto-elewacja do administratora (UAC) bez okna konsoli ---
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
 if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $scriptPath = $MyInvocation.MyCommand.Definition
    if (-not [string]::IsNullOrWhiteSpace($scriptPath)) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = (Get-Process -Id $PID).Path
        $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$scriptPath`""
        $psi.Verb = "runas"
        $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
        try {
            [System.Diagnostics.Process]::Start($psi) | Out-Null
        } catch {
            [System.Windows.Forms.MessageBox]::Show("Wymagane uprawnienia administratora.", "UAC", "OK", "Warning") 2>$null
        }
    }
    exit
}
# #Requires -RunAsAdministrator
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

# --- Funkcje pomocnicze ---
function Convert-MaskToPrefixLength {
    param([string]$Mask)
    $octets = $Mask.Trim().Split('.')
    if ($octets.Count -ne 4) { throw "Nieprawidłowa maska: $Mask" }
    $binary = ''
    foreach ($o in $octets) {
        $n = 0
        if (-not [int]::TryParse($o, [ref]$n) -or $n -lt 0 -or $n -gt 255) {
            throw "Nieprawidłowy oktet w masce: $Mask"
        }
        $binary += [Convert]::ToString($n, 2).PadLeft(8, '0')
    }
    if ($binary -notmatch '^1*0*$') { throw "Maska nie jest ciągła: $Mask" }
    return ($binary -replace '0', '').Length
}

function Convert-PrefixLengthToMask {
    param([int]$PrefixLength)
    if ($PrefixLength -lt 0 -or $PrefixLength -gt 32) { return "0.0.0.0" }
    $maskUint = if ($PrefixLength -eq 0) { [uint32]0 } else { ([uint32]::MaxValue) -shl (32 - $PrefixLength) }
    $bytes = [BitConverter]::GetBytes($maskUint)
    [Array]::Reverse($bytes)
    return ($bytes -join '.')
}
# obsługa VLANów
function Test-AdapterVlanSupport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$InterfaceAlias
    )

    $adapter = Get-NetAdapter -Name $InterfaceAlias -ErrorAction SilentlyContinue
    if (-not $adapter) {
        return [PSCustomObject]@{
            Supported = $false
            Mode      = 'NotFound'
            Property  = $null
            Current   = $null
        }
    }

    # 1. Sterowniki fizyczne (najczesciej Intel: "VLAN ID", czasem "Priority & VLAN" / "802.1Q VLAN ID")
    $props = Get-NetAdapterAdvancedProperty -Name $InterfaceAlias -ErrorAction SilentlyContinue
    $vlanProp = $props | Where-Object {
        $_.DisplayName -match '(?i)\bvlan\s*id\b|802\.1q\s*vlan' -or
        $_.RegistryKeyword -match '(?i)^vlanid$'
    } | Select-Object -First 1

    if ($vlanProp) {
        return [PSCustomObject]@{
            Supported = $true
            Mode      = 'AdvancedProperty'
            Property  = $vlanProp
            Current   = $vlanProp.DisplayValue
        }
    }

    # 2. Opcjonalnie: wirtualne karty Hyper-V (vEthernet)
    $vmNic = Get-VMNetworkAdapter -ManagementOS -SwitchName * -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $InterfaceAlias -or $_.SwitchName -eq $InterfaceAlias } |
        Select-Object -First 1

    if ($vmNic) {
        $vlanCfg = Get-VMNetworkAdapterVlan -VMNetworkAdapter $vmNic -ErrorAction SilentlyContinue
        return [PSCustomObject]@{
            Supported = $true
            Mode      = 'HyperV'
            Property  = $vlanCfg
            Current   = if ($vlanCfg.OperationMode -eq 'Access') { $vlanCfg.AccessVlanId } else { $vlanCfg.OperationMode }
        }
    }

    return [PSCustomObject]@{
        Supported = $false
        Mode      = 'None'
        Property  = $null
        Current   = $null
    }
}

function Set-AdapterVlanInteractive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$InterfaceAlias
    )

    $info = Test-AdapterVlanSupport -InterfaceAlias $InterfaceAlias
    if (-not $info.Supported) {
        Write-Warning "Karta '$InterfaceAlias' nie udostepnia konfiguracji VLAN w sterowniku/systemie."
        return
    }

    Write-Host "Karta '$InterfaceAlias' obsluguje VLAN (tryb: $($info.Mode), aktualnie: $($info.Current))."
    $raw = Read-Host "Podaj numer VLAN (1-4094), '0'/'off' aby wylaczyc lub Enter aby pominac"
    if ([string]::IsNullOrWhiteSpace($raw)) { return }

# --- VLAN
$vlanCurrent = if ($vlanInfo.Supported) { $vlanInfo.Current } else { 'N/A' }
Write-Host "Interfejs: $selectedAlias | VLAN: $vlanCurrent"
# --- koniec VLAN

    $trimmed = $raw.Trim()
    $disableVlan = $trimmed -match '^(0|off|none|disable)$'

    if (-not $disableVlan) {
        [int]$vlanId = 0
        if (-not [int]::TryParse($trimmed, [ref]$vlanId) -or $vlanId -lt 1 -or $vlanId -gt 4094) {
            Write-Warning "Nieprawidlowy numer VLAN: '$trimmed'. Dopuszczalny zakres to 1-4094."
            return
        }
    }

    switch ($info.Mode) {
        'AdvancedProperty' {
            $prop = $info.Property
            if ($disableVlan) {
                # U czesci sterownikow wylaczenie to '0', u innych pusta wartosc / 'Disabled'
                $valid = @($prop.ValidDisplayValues)
                $target = if ($valid -contains '0') { '0' }
                          elseif ($valid -contains 'Disabled') { 'Disabled' }
                          elseif ($valid -contains 'None') { 'None' }
                          else { '' }
                Set-NetAdapterAdvancedProperty -Name $InterfaceAlias -DisplayName $prop.DisplayName -DisplayValue $target -ErrorAction Stop
                Write-Host "Wylaczono VLAN na '$InterfaceAlias'."
            }
            else {
                Set-NetAdapterAdvancedProperty -Name $InterfaceAlias -DisplayName $prop.DisplayName -DisplayValue ([string]$vlanId) -ErrorAction Stop
                Write-Host "Ustawiono VLAN $vlanId na '$InterfaceAlias' (uwaga: karta moze na chwile zerwac link)."
            }
        }
        'HyperV' {
            $vmNic = $info.Property
            if ($disableVlan) {
                Set-VMNetworkAdapterVlan -VMNetworkAdapter $vmNic -Untagged -ErrorAction Stop
                Write-Host "Wylaczono tagowanie VLAN na vEthernet '$InterfaceAlias'."
            }
            else {
                Set-VMNetworkAdapterVlan -VMNetworkAdapter $vmNic -Access -VlanId $vlanId -ErrorAction Stop
                Write-Host "Ustawiono Access VLAN $vlanId na vEthernet '$InterfaceAlias'."
            }
        }
    }
}
# --- Główne okno ---
$form = New-Object System.Windows.Forms.Form
$form.Text = "IP Config Tool (Multi-IP)"
$form.Size = New-Object System.Drawing.Size(500, 565)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false
$form.Font = New-Object System.Drawing.Font("Segoe UI", 9)

# --- Wybór karty sieciowej ---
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

$lblVlan = New-Object System.Windows.Forms.Label
$lblVlan.Text = "VLAN ID (1-4094 / 0):"
$lblVlan.Location = New-Object System.Drawing.Point(15, 368)
$lblVlan.AutoSize = $true
$form.Controls.Add($lblVlan)

$txtVlan = New-Object System.Windows.Forms.TextBox
$txtVlan.Location = New-Object System.Drawing.Point(145, 365)
$txtVlan.Size = New-Object System.Drawing.Size(90, 24)
$form.Controls.Add($txtVlan)

# --- Sekcja wielu adresów IP ---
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
$txtIP.Text = "192.168.4.205"
$txtIP.Location = New-Object System.Drawing.Point(12, 43)
$txtIP.Size = New-Object System.Drawing.Size(155, 24)
$grpIP.Controls.Add($txtIP)

$lblMask = New-Object System.Windows.Forms.Label
$lblMask.Text = "Maska podsieci:"
$lblMask.Location = New-Object System.Drawing.Point(178, 24)
$lblMask.AutoSize = $true
$grpIP.Controls.Add($lblMask)

$txtMask = New-Object System.Windows.Forms.TextBox
$txtMask.Text = "255.255.254.0"
$txtMask.Location = New-Object System.Drawing.Point(178, 43)
$txtMask.Size = New-Object System.Drawing.Size(145, 24)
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

# --- Brama i DNS ---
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

# -- vlany
Set-AdapterVlanInteractive -InterfaceAlias $selectedAlias
if ($vlanInfo.Supported) {
    Start-Sleep -Seconds 2
}

# --- Przyciski akcji ---
$btnSetStatic = New-Object System.Windows.Forms.Button
$btnSetStatic.Text = "Ustaw statyczne IP"
$btnSetStatic.Location = New-Object System.Drawing.Point(15, 377)
$btnSetStatic.Size = New-Object System.Drawing.Size(220, 34)
$btnSetStatic.BackColor = [System.Drawing.Color]::FromArgb(0, 120, 215)
$btnSetStatic.ForeColor = [System.Drawing.Color]::White
$btnSetStatic.FlatStyle = "Flat"
$form.Controls.Add($btnSetStatic)

$btnSetDHCP = New-Object System.Windows.Forms.Button
$btnSetDHCP.Text = "Ustaw DHCP"
$btnSetDHCP.Location = New-Object System.Drawing.Point(250, 377)
$btnSetDHCP.Size = New-Object System.Drawing.Size(220, 34)
$form.Controls.Add($btnSetDHCP)

# --- Log / status ---
$txtLog = New-Object System.Windows.Forms.TextBox
$txtLog.Location = New-Object System.Drawing.Point(15, 423)
$txtLog.Size = New-Object System.Drawing.Size(455, 88)
$txtLog.Multiline = $true
$txtLog.ScrollBars = "Vertical"
$txtLog.ReadOnly = $true
$txtLog.BackColor = [System.Drawing.Color]::White
$form.Controls.Add($txtLog)

# --- Funkcje logiki ---
function Write-Log {
    param([string]$Msg)
    $time = (Get-Date).ToString("HH:mm:ss")
    $txtLog.AppendText("[$time] $Msg`r`n")
}

function Load-Adapters {
    $cmbAdapter.Items.Clear()
    $adapters = Get-NetAdapter | Sort-Object -Property Status, Name
    foreach ($a in $adapters) {
        [void]$cmbAdapter.Items.Add("$($a.Name) [$($a.Status)] - $($a.InterfaceDescription)")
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

    $vlanInfo = Test-AdapterVlanSupport -InterfaceAlias $name
    if ($vlanInfo.Supported) {
        $txtVlan.Enabled = $true
        $txtVlan.Text = [string]$vlanInfo.Current
        $lblCurrent.Text += " | VLAN: $($vlanInfo.Current)"
    } else {
        $txtVlan.Enabled = $false
        $txtVlan.Text = ""
        $lblCurrent.Text += " | VLAN: brak"
    }

    $lstIPs.Items.Clear()
    $txtGW.Text = ""
    $txtDNS.Text = ""

    try {
        $ipIf = Get-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $dhcpState = if ($ipIf) { $ipIf.Dhcp.ToString() } else { "Nieznany" }

        $ipObjs = Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                  Where-Object { $_.IPAddress -notlike "169.254.*" }

        # Priorytet: adresy z SkipAsSource=$false (główne) na górze
        $ipObjs = $ipObjs | Sort-Object -Property @{Expression = { $_.SkipAsSource }; Ascending = $true}, IPAddress

        foreach ($obj in $ipObjs) {
            $mask = Convert-PrefixLengthToMask -PrefixLength $obj.PrefixLength
            $entry = "$($obj.IPAddress)/$($obj.PrefixLength) ($mask)"
            if (-not $lstIPs.Items.Contains($entry)) {
                [void]$lstIPs.Items.Add($entry)
            }
        }

        $routes = Get-NetRoute -InterfaceAlias $name -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
                  Sort-Object -Property RouteMetric
        if ($routes) {
            $txtGW.Text = ($routes | Select-Object -First 1 -ExpandProperty NextHop)
        }

        $dns = Get-DnsClientServerAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue
        if ($dns -and $dns.ServerAddresses) {
            $txtDNS.Text = ($dns.ServerAddresses -join ", ")
        }

        $lblCurrent.Text = "Karta: $name | DHCP: $dhcpState | Adresów IPv4: $($lstIPs.Items.Count)"
    } catch {
        $lblCurrent.Text = "Błąd odczytu konfiguracji dla: $name"
        Write-Log "Błąd odczytu '$name': $($_.Exception.Message)"
    }
}

# --- Zdarzenia ---
$cmbAdapter.Add_SelectedIndexChanged({ Sync-AdapterConfigToUI })
$btnRefresh.Add_Click({ Load-Adapters; Write-Log "Odświeżono listę kart sieciowych." })
$btnLoadCurrent.Add_Click({ Sync-AdapterConfigToUI; Write-Log "Wczytano aktualne adresy z karty." })
$btnClearList.Add_Click({ $lstIPs.Items.Clear(); Write-Log "Wyczyszczono listę adresów w oknie." })

$btnAddIP.Add_Click({
    $ip = $txtIP.Text.Trim()
    $mask = $txtMask.Text.Trim()
    if (-not ($ip -match '^\d{1,3}(\.\d{1,3}){3}$')) {
        [System.Windows.Forms.MessageBox]::Show("Podaj poprawny adres IPv4.", "Błąd", "OK", "Warning")
        return
    }
    try {
        $prefix = Convert-MaskToPrefixLength -Mask $mask
        $entry = "$ip/$prefix ($mask)"
        if (-not $lstIPs.Items.Contains($entry)) {
            [void]$lstIPs.Items.Add($entry)
        }
    } catch {
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Błąd maski", "OK", "Warning")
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
        if ($ip -and $mask) {
            try {
                $prefix = Convert-MaskToPrefixLength -Mask $mask
                [void]$lstIPs.Items.Add("$ip/$prefix ($mask)")
            } catch {
                [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Błąd", "OK", "Warning")
                return
            }
        } else {
            [System.Windows.Forms.MessageBox]::Show("Dodaj co najmniej jeden adres IP.", "Uwaga", "OK", "Warning")
            return
        }
    }

    try {
        Set-NetIPInterface -InterfaceAlias $name -Dhcp Disabled -ErrorAction Stop
        Get-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction SilentlyContinue |
            Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
        Get-NetRoute -InterfaceAlias $name -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
            Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue

        $gw = $txtGW.Text.Trim()
        for ($i = 0; $i -lt $lstIPs.Items.Count; $i++) {
            $item = $lstIPs.Items[$i].ToString()
            $ipPart, $rest = $item.Split('/')
            $prefix = [int]($rest.Split(' ')[0])

            if ($i -eq 0 -and $gw -ne '') {
                New-NetIPAddress -InterfaceAlias $name -IPAddress $ipPart -PrefixLength $prefix -DefaultGateway $gw -ErrorAction Stop | Out-Null
                Write-Log "Ustawiono główne IP: $ipPart/$prefix, brama: $gw"
            } else {
                New-NetIPAddress -InterfaceAlias $name -IPAddress $ipPart -PrefixLength $prefix -SkipAsSource $true -ErrorAction Stop | Out-Null
                Write-Log "Dodano dodatkowe IP: $ipPart/$prefix"
            }
        }

        $dnsRaw = $txtDNS.Text.Trim()
        if ($dnsRaw -ne '') {
            $dnsList = $dnsRaw.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' }
            Set-DnsClientServerAddress -InterfaceAlias $name -ServerAddresses $dnsList -ErrorAction Stop
            Write-Log "Ustawiono DNS: $($dnsList -join ', ')"
        }

        Sync-AdapterConfigToUI
    } catch {
        Write-Log "BŁĄD: $($_.Exception.Message)"
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Błąd konfiguracji", "OK", "Error")
    }
})

$btnSetDHCP.Add_Click({
    $name = Get-SelectedAdapterName
    if (-not $name) { return }
    try {
        Set-NetIPInterface -InterfaceAlias $name -Dhcp Enabled -ErrorAction Stop
        Get-NetRoute -InterfaceAlias $name -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
            Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        Set-DnsClientServerAddress -InterfaceAlias $name -ResetServerAddresses -ErrorAction Stop
        Write-Log "Przełączono kartę '$name' na DHCP (IP + DNS)."
        Start-Sleep -Milliseconds 800
        Sync-AdapterConfigToUI
    } catch {
        Write-Log "BŁĄD DHCP: $($_.Exception.Message)"
    }
})

# Start
Load-Adapters
Write-Log "Gotowe. Aktualne adresy ładują się automatycznie po zmianie karty."
[void]$form.ShowDialog()
