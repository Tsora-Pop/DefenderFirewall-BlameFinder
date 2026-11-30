<#
.SYNOPSIS
    Firewall Blame-Finder v2 - proves whether Windows Defender Firewall, another WFP component
    (VPN / ZTNA / EDR / MDE), or the network/destination is responsible for a failed TCP connection.

.DESCRIPTION
    Outbound mode
      1. Records effective (ActiveStore = GPO + MDM + local) firewall profile state for the egress interface.
      2. Inventories non-Microsoft WFP providers (VPN, ZTNA, EDR) and their filter/callout counts.
      3. Runs Test-NetConnection, then a raw socket probe that classifies the failure precisely:
           WSAEACCES (10013)   -> blocked on THIS host by WFP
           ConnectionRefused   -> RST from destination (or a device in front of it)
           TimedOut            -> silent drop upstream / at destination
           Host/NetUnreachable -> ICMP unreachable from a router
      4. Pulls WFP drop events (Security 5152/5157, fallback: netsh wfp netevents), resolves the
         FilterRTID to the WFP filter + provider, and matches it to a Defender rule in ActiveStore.
      5. Checks MDE Network Protection (Defender Operational 1125/1126) - often mistaken for the firewall.
      6. If Defender's default policy is the cause, recommends a least-privilege allow rule, optionally
         applies it as a temporary local rule, validates, and rolls back on failure.

    Inbound mode
      Checks for a listener (and loopback-only listeners), looks back for inbound drops, then watches
      live while you trigger the connection from the client.

    Every run writes a .log and a .json evidence report to -LogDirectory.

.PARAMETER RemoteAddress
    Outbound: destination IP/hostname. Inbound: client IP (or omit / 'Any').
.PARAMETER Port
    TCP port. Outbound = remote port, Inbound = local listening port.
.PARAMETER ApplicationPath
    The real application that is failing. The probe runs as powershell.exe, so this is what makes
    app-scoped rules (and app-scoped blocks) visible.
.PARAMETER AutoTestFix
    If Defender default policy is the cause: create a temporary allow rule, validate, roll back on failure.
.PARAMETER TempRuleTTLMinutes
    A SYSTEM scheduled task removes the temporary rule after this many minutes (0 = no expiry).
.PARAMETER LookbackMinutes
    How far back to search for historic drops for -ApplicationPath / inbound traffic.
.PARAMETER WatchSeconds
    How long to watch live traffic (inbound tests and app-scoped rule validation).
.PARAMETER RemoveTempRules
    Remove every temporary rule and expiry task this tool created, then exit.
.PARAMETER KeepAuditPolicy
    Do not restore the WFP audit policy the tool enabled.

.EXAMPLE
    .\Firewall-BlameFinder.ps1 -GUI
.EXAMPLE
    .\Firewall-BlameFinder.ps1 -RemoteAddress app01.corp.local -Port 443
.EXAMPLE
    .\Firewall-BlameFinder.ps1 -RemoteAddress 10.50.12.5 -Port 1433 -ApplicationPath 'C:\Program Files\App\app.exe' -AutoTestFix -TempRuleTTLMinutes 30
.EXAMPLE
    .\Firewall-BlameFinder.ps1 -Direction Inbound -Port 8443 -RemoteAddress 10.20.0.15 -AutoTestFix
.EXAMPLE
    .\Firewall-BlameFinder.ps1 -RemoveTempRules

.NOTES
    Exit codes: 0 = no issue, 10 = Defender Firewall, 20 = other local WFP component,
                30/31 = network / destination / listener, 1 = undetermined or error.
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding(DefaultParameterSetName = 'Diagnose')]
param(
    [Parameter(ParameterSetName = 'Diagnose')]
    [string]$RemoteAddress,

    [Parameter(ParameterSetName = 'Diagnose')]
    [ValidateRange(1, 65535)]
    [int]$Port,

    [Parameter(ParameterSetName = 'Diagnose')]
    [ValidateSet('Outbound', 'Inbound')]
    [string]$Direction = 'Outbound',

    [Parameter(ParameterSetName = 'Diagnose')]
    [string]$ApplicationPath,

    [Parameter(ParameterSetName = 'Diagnose')]
    [switch]$AutoTestFix,

    [Parameter(ParameterSetName = 'Diagnose')]
    [ValidateRange(0, 10080)]
    [int]$TempRuleTTLMinutes = 60,

    [Parameter(ParameterSetName = 'Diagnose')]
    [ValidateRange(1, 1440)]
    [int]$LookbackMinutes = 15,

    [Parameter(ParameterSetName = 'Diagnose')]
    [ValidateRange(5, 600)]
    [int]$WatchSeconds = 60,

    [Parameter(ParameterSetName = 'Diagnose')]
    [ValidateRange(1000, 30000)]
    [int]$TimeoutMs = 5000,

    [Parameter(ParameterSetName = 'Diagnose')]
    [switch]$GUI,

    [Parameter(ParameterSetName = 'Cleanup', Mandatory = $true)]
    [switch]$RemoveTempRules,

    [switch]$KeepAuditPolicy,

    [string]$LogDirectory = "$env:ProgramData\FirewallBlameFinder\Logs"
)

#region Constants
$script:ToolVersion   = '2.0.1'
$script:TempRuleGroup = 'FirewallBlameFinder (Temporary)'
$script:TaskPath      = '\FirewallBlameFinder\'

# Well-known WFP provider keys (fwpmu.h). Classification also falls back to provider names
# and to matching the filter name against Defender rules, so an unknown key is not fatal.
$script:MsftProviderKeys = @{
    '{decc16ca-3f33-4346-be1e-8fb4ae0f3d62}' = 'MPSSVC_WF'      # Windows Defender Firewall
    '{4b153735-1049-4480-aab4-d1b9bdc03710}' = 'MPSSVC_WSH'     # Windows Service Hardening
    '{10ad9216-ccde-456c-8b16-e9f04e60a90b}' = 'IKEEXT'
    '{3c6c05a9-c05c-4bb9-8338-2327814ce8bf}' = 'IPSEC_DOSP'
    '{76cfcd30-3394-432d-bed3-441ae50e63c3}' = 'TCP_TEMPLATES'
    '{896aa19e-9a34-4bcb-ae79-beb9127c84b9}' = 'TCP_CHIMNEY'
    # netsh usually prints these symbolically instead (confirmed: fwpm_provider_mpssvc_wf) - see Get-MsftProviderClass
}

# Localized message tokens used for LayerName in Security events 5152/5157
$script:LayerTokens = @{
    '%%14608' = 'Resource Assignment (ALE bind)'
    '%%14609' = 'Listen (ALE auth listen)'
    '%%14610' = 'Receive/Accept (ALE auth recv-accept)'
    '%%14611' = 'Connect (ALE auth connect)'
}

$script:TunnelAdapterPattern = 'VPN|TAP-|Wintun|WireGuard|PANGP|GlobalProtect|AnyConnect|Cisco Secure|Zscaler|Netskope|Forti|Juniper|Pulse|Ivanti|Cloudflare|WARP|Tailscale|ZeroTier|OpenVPN|Check Point|SonicWall|Palo Alto|Tunnel'

$script:AuditSubcategories = [ordered]@{
    '{0CCE9225-69AE-11D9-BED3-505054503030}' = 'Filtering Platform Packet Drop'   # 5152
    '{0CCE9226-69AE-11D9-BED3-505054503030}' = 'Filtering Platform Connection'    # 5157
}
$script:OriginalAudit = @{}

$script:VerdictInfo = @{
    'NO_ISSUE'                            = @{ Exit = 0;  Blame = 'Nobody';                                     Text = 'The connection succeeded from this host.' }
    'DEFENDER_EXPLICIT_BLOCK_RULE'        = @{ Exit = 10; Blame = 'Windows Defender Firewall (block rule)';     Text = 'An explicit Defender Firewall BLOCK rule dropped the traffic. Block rules win over allow rules, so an allow rule will not fix this - the block rule must be changed at its source.' }
    'DEFENDER_DEFAULT_POLICY'             = @{ Exit = 10; Blame = 'Windows Defender Firewall (default action)'; Text = 'No allow rule matched, so the profile default BLOCK action dropped the traffic.' }
    'DEFENDER_BOOT_TIME_FILTER'           = @{ Exit = 10; Blame = 'Windows Defender Firewall (boot-time filter)'; Text = 'The boot-time filter dropped the traffic. It is active while the firewall service (MpsSvc) is not running.' }
    'WINDOWS_SERVICE_HARDENING'           = @{ Exit = 20; Blame = 'Windows Service Hardening (not a firewall rule)'; Text = 'A Windows Service Hardening restriction blocked the service. Ordinary allow rules do not override it.' }
    'WINDOWS_IPSEC_POLICY'                = @{ Exit = 20; Blame = 'IPsec / connection security rules';          Text = 'IPsec policy (connection security rule / IKE) dropped the traffic, usually because authentication failed or was required.' }
    'MICROSOFT_NON_FIREWALL_WFP'          = @{ Exit = 20; Blame = 'Other Microsoft WFP component';              Text = 'A Microsoft WFP component that is not the Defender Firewall rule set dropped it (e.g. MDE device isolation, AppContainer, Hyper-V / WinNAT).' }
    'DEFENDER_NETWORK_PROTECTION'         = @{ Exit = 20; Blame = 'MDE Network Protection (not the firewall)';  Text = 'Microsoft Defender for Endpoint Network Protection / indicators / web content filtering blocked it. This is NOT Defender Firewall.' }
    'THIRD_PARTY_WFP'                     = @{ Exit = 20; Blame = 'Third-party WFP software (VPN / ZTNA / EDR)'; Text = 'A non-Microsoft WFP provider dropped the traffic on this host. Defender Firewall rules were not the cause.' }
    'LOCAL_WFP_DROP_UNATTRIBUTED'         = @{ Exit = 20; Blame = 'Local WFP (owner not determined)';           Text = 'The connection was blocked on this host, but the responsible filter could not be attributed (audit events or filter lookup unavailable).' }
    'DESTINATION_REFUSED'                 = @{ Exit = 30; Blame = 'Destination host / service';                 Text = 'A TCP RST came back: the destination (or a device in front of it) actively refused the port. Nothing on this host blocked it.' }
    'NETWORK_UNREACHABLE'                 = @{ Exit = 30; Blame = 'Network routing';                            Text = 'A router reported the host or network unreachable (ICMP).' }
    'UPSTREAM_OR_DESTINATION_SILENT_DROP' = @{ Exit = 30; Blame = 'Network path or destination';                Text = 'The SYN left this host, nothing came back, and no local drop was recorded: an upstream firewall, the destination host firewall, or routing silently dropped it. Run this tool in Inbound mode on the destination to clear that side.' }
    'TUNNEL_OR_UPSTREAM_SILENT_DROP'      = @{ Exit = 30; Blame = 'VPN/ZTNA tunnel or network path';            Text = 'Traffic left through a VPN/ZTNA adapter and timed out with no local drop: the tunnel, its cloud policy, or the far side dropped it.' }
    'INBOUND_NO_LISTENER'                 = @{ Exit = 31; Blame = 'Local service (not listening)';              Text = 'No process is listening on the port. Clients fail regardless of firewall configuration.' }
    'INBOUND_LISTENER_LOOPBACK_ONLY'      = @{ Exit = 31; Blame = 'Local service (loopback-only binding)';      Text = 'The service only listens on loopback, so remote clients cannot reach it regardless of firewall configuration.' }
    'INBOUND_NOT_REACHING_HOST'           = @{ Exit = 30; Blame = 'Network path / client side';                 Text = 'No inbound attempts reached this host''s WFP during the window: perimeter firewall / NSG / routing, or the client never sent them.' }
    'UNDETERMINED'                        = @{ Exit = 1;  Blame = 'Undetermined';                               Text = 'The evidence was not conclusive. Review the log.' }
}

# Names of functions/variables copied into the GUI background runspace.
$script:CoreFunctionNames = @(
    'Write-Log','Add-Evidence','Get-AuditSetting','Get-NodeText','Read-WfpXmlFile','Get-WfpXml','Get-MsftProviderClass','Clear-WfpCache','Get-WfpProviders',
    'Test-IsMicrosoftProvider','Get-ThirdPartyWFPProviders','Get-FilterOwner','Find-FirewallRuleByName',
    'Resolve-WFPFilter','Convert-DevicePathToDosPath','Get-ProbeExecutable','Resolve-TargetAddress','Test-IsCgnat',
    'Get-EgressInfo','Get-EffectiveFirewallProfiles','Invoke-TncCheck','Test-TcpPort','Get-WFPDropEvents',
    'Get-WFPNetEventDrops','Get-NetworkProtectionEvents','Get-DropAttribution','Get-VerdictFromFilter',
    'Test-PortInSpec','Find-NearMissAllowRules','Get-ListenerInfo','New-RuleRecommendation',
    'Format-NetFirewallRuleCommand','Register-TempRuleExpiry','New-TempFirewallRule','Remove-TempFirewallRule',
    'Remove-FWBFTempRules','Get-MatchingEstablished','Watch-Traffic','Test-TemporaryFirewallRule',
    'Set-Verdict','Complete-Report','Invoke-FirewallDiagnosis'
)
$script:SharedVariableNames = @(
    'ToolVersion','TempRuleGroup','TaskPath','MsftProviderKeys','LayerTokens','TunnelAdapterPattern','AuditSubcategories',
    'VerdictInfo','LogFile','LogDirectory','WorkDir','SessionTimestamp','LogLock','UI_Queue','Config'
)
#endregion

#region Logging
function Write-Log {
    param(
        [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'SUCCESS', 'VERDICT', 'EVIDENCE')][string]$Level = 'INFO'
    )
    $line = '[{0}] [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($script:LogFile) {
        [System.Threading.Monitor]::Enter($script:LogLock)
        try { [System.IO.File]::AppendAllText($script:LogFile, $line + [Environment]::NewLine) } catch { }
        finally { [System.Threading.Monitor]::Exit($script:LogLock) }
    }
    # GUI mode: a DispatcherTimer on the UI thread drains this queue (thread-safe, no cross-thread UI calls).
    if ($script:UI_Queue) { $script:UI_Queue.Enqueue($line); return }
    $color = switch ($Level) { 'WARN' { 'Yellow' } 'ERROR' { 'Red' } 'SUCCESS' { 'Green' } 'VERDICT' { 'Cyan' } 'EVIDENCE' { 'White' } default { 'Gray' } }
    Write-Host $line -ForegroundColor $color
}

function Add-Evidence {
    param([string]$Text)
    if ($script:CurrentReport) { $script:CurrentReport.Evidence.Add($Text) }
    Write-Log $Text 'EVIDENCE'
}
#endregion

#region Audit policy
function Get-AuditSetting {
    param([string]$Guid)
    $lines = @(auditpol.exe /get "/subcategory:$Guid" /r 2>$null | Where-Object { $_ -and $_.Trim() })
    if ($lines.Count -lt 2) { return $null }
    $row = $lines | ConvertFrom-Csv | Select-Object -First 1
    # Column 5 = Inclusion Setting (index-based so a localized header does not break it)
    return [string](@($row.PSObject.Properties)[4].Value)
}

function Enable-WFPAuditing {
    Write-Log 'Checking WFP audit policy (Filtering Platform Packet Drop / Connection - Failure)...'
    foreach ($guid in $script:AuditSubcategories.Keys) {
        $name = $script:AuditSubcategories[$guid]
        $setting = Get-AuditSetting -Guid $guid
        if ($setting -match 'Failure') { Write-Log "  $name already audits Failure ($setting)."; continue }
        auditpol.exe /set "/subcategory:$guid" /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Log "  Could not enable Failure auditing for $name (auditpol exit $LASTEXITCODE)." 'ERROR'; continue }
        if ($null -ne $setting) {
            $script:OriginalAudit[$guid] = $setting
            Write-Log "  Enabled Failure auditing for $name (was '$setting'); it will be restored on exit." 'WARN'
        } else {
            Write-Log "  Enabled Failure auditing for $name (previous value unreadable - will NOT be auto-restored)." 'WARN'
        }
    }
    Write-Log 'If Advanced Audit Policy is enforced by GPO a refresh may override this; the tool falls back to WFP net events.'
}

function Restore-WFPAuditing {
    foreach ($guid in @($script:OriginalAudit.Keys)) {
        auditpol.exe /set "/subcategory:$guid" /failure:disable | Out-Null
        Write-Log "Restored Failure auditing for $($script:AuditSubcategories[$guid]) to its original state."
    }
    $script:OriginalAudit.Clear()
}
#endregion

#region WFP state helpers
function Get-NodeText {
    param($Node, [string]$XPath)
    if (-not $Node) { return $null }
    $n = $Node.SelectSingleNode($XPath)
    if ($n) { return $n.InnerText } else { return $null }
}

function Read-WfpXmlFile {
    # 'netsh wfp show state' can emit more than one top-level element, which XmlDocument.Load rejects
    # ("There are multiple root elements"). Fall back to wrapping the content in a synthetic root.
    param([string]$Path)
    try {
        $doc = New-Object System.Xml.XmlDocument
        $doc.Load($Path)
        return $doc
    } catch {
        $why = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
        Write-Log "  Strict XML load failed ($why) - reloading as a multi-root fragment."
    }
    $text = [System.IO.File]::ReadAllText($Path)
    $text = [regex]::Replace($text, '<\?xml[^>]*\?>', '')
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml("<fwbfRoot>$text</fwbfRoot>")
    $tops = @($doc.DocumentElement.ChildNodes | Where-Object { $_.NodeType -eq 'Element' } | ForEach-Object { $_.Name } | Select-Object -Unique)
    Write-Log "  Fragment load OK; top-level elements: $($tops -join ', ')"
    return $doc
}

function Get-WfpXml {
    param([ValidateSet('state', 'filters')][string]$Kind)
    # Cache successes AND failures so a failing export is not re-run several times per diagnosis.
    if ($null -eq $script:WfpXmlCache) { $script:WfpXmlCache = @{} }
    if ($script:WfpXmlCache.ContainsKey($Kind)) { return $script:WfpXmlCache[$Kind] }

    $path = Join-Path $script:WorkDir ("wfp_{0}_{1}.xml" -f $Kind, [guid]::NewGuid().ToString('N'))
    Write-Log "Exporting WFP $Kind (netsh wfp show $Kind) - can take 10-30s on hosts with heavy EDR/VPN filtering..."
    & netsh.exe wfp show $Kind "file=$path" | Out-Null
    $doc = $null
    if (-not (Test-Path -LiteralPath $path)) {
        Write-Log "netsh wfp show $Kind produced no file." 'WARN'
    } else {
        try { $doc = Read-WfpXmlFile -Path $path }
        catch { Write-Log "Failed to parse WFP $Kind XML even as a fragment: $($_.Exception.Message)" 'WARN' }
        finally { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
    }
    $script:WfpXmlCache[$Kind] = $doc
    return $doc
}

function Clear-WfpCache {
    $script:WfpXmlCache = @{}
    $script:WfpProviderCache = $null
}

function Get-MsftProviderClass {
    # netsh prints SYMBOLIC names (e.g. fwpm_provider_mpssvc_wf) for Microsoft-defined provider GUIDs
    # and raw GUIDs for everything else, so a 'fwpm_provider_' prefix itself identifies Microsoft.
    param([string]$Key)
    if (-not $Key) { return $null }
    $k = $Key.ToLowerInvariant()
    if ($script:MsftProviderKeys.ContainsKey($k)) { return $script:MsftProviderKeys[$k] }
    if ($k.StartsWith('fwpm_provider_')) { return $k.Substring(14).ToUpperInvariant() }
    return $null
}

function Get-WfpProviders {
    if ($script:WfpProviderCache) { return $script:WfpProviderCache }
    $doc = Get-WfpXml -Kind state
    if (-not $doc) { return @() }
    $list = foreach ($item in $doc.SelectNodes('//providers/item')) {
        $key = Get-NodeText $item 'providerKey'
        [pscustomobject]@{
            ProviderKey = if ($key) { $key.ToLowerInvariant() } else { $null }
            Name        = Get-NodeText $item 'displayData/name'
            Description = Get-NodeText $item 'displayData/description'
            ServiceName = Get-NodeText $item 'serviceName'
        }
    }
    $script:WfpProviderCache = @($list)
    return $script:WfpProviderCache
}

function Test-IsMicrosoftProvider {
    param($Provider)
    if (-not $Provider) { return $false }
    if (Get-MsftProviderClass $Provider.ProviderKey) { return $true }
    if ($Provider.Name -match '^(Microsoft|Windows)\b') { return $true }
    if ($Provider.ServiceName -match '^(mpssvc|bfe|ikeext|policyagent|iphlpsvc|tcpip|winnat|sharedaccess|hns|vmms|sense|wdnissvc|windefend)$') { return $true }
    return $false
}

function Get-ThirdPartyWFPProviders {
    $doc = Get-WfpXml -Kind state
    $tp = @(Get-WfpProviders | Where-Object { -not (Test-IsMicrosoftProvider $_) })
    foreach ($p in $tp) {
        $callouts = 0; $filters = 0
        if ($doc -and $p.ProviderKey) {
            $callouts = $doc.SelectNodes("//callouts/item[providerKey='$($p.ProviderKey)']").Count
            $filters  = $doc.SelectNodes("//filters/item[providerKey='$($p.ProviderKey)']").Count
        }
        $p | Add-Member -NotePropertyName Callouts -NotePropertyValue $callouts -Force
        $p | Add-Member -NotePropertyName Filters  -NotePropertyValue $filters  -Force
    }
    return $tp
}

function Get-FilterOwner {
    param([string]$FilterName, [string]$ProviderKey, [string]$ProviderName, [string]$ProviderDescription, $MatchedRule)
    $key = if ($ProviderKey) { $ProviderKey.ToLowerInvariant() } else { '' }
    $provText = "$ProviderName $ProviderDescription"

    if ($MatchedRule) { return 'DefenderFirewall' }
    if ($FilterName -match '^Boot Time Filter') { return 'BootTime' }
    $class = Get-MsftProviderClass $key
    if ($class) {
        if ($class -eq 'MPSSVC_WF')                 { return 'DefenderFirewall' }
        if ($class -eq 'MPSSVC_WSH')                { return 'ServiceHardening' }
        if ($class -match '^(IKEEXT|IPSEC|AUTHIP)') { return 'IPsec' }
        return 'OtherMicrosoft'   # e.g. MPSSVC_EDP, MPSSVC_APP_ISOLATION, TCP_TEMPLATES
    }
    if ($FilterName -match '^WSH ' -or $provText -match 'Service Hardening') { return 'ServiceHardening' }
    if ($provText -match 'Windows (Defender )?Firewall|MPSSVC' -or
        $FilterName -match '^(Default (Outbound|Inbound)|Query User|Port Scanning Prevention|Block (Outbound|Inbound) Default)') { return 'DefenderFirewall' }
    if ($provText -match 'IPsec|IKE|AuthIP') { return 'IPsec' }
    if ($ProviderName -match '^(Microsoft|Windows)\b') { return 'OtherMicrosoft' }
    if ($key) { return 'ThirdParty' }
    return 'Unknown'
}

function Find-FirewallRuleByName {
    param([string]$Name)
    if (-not $Name) { return $null }
    $escaped = [System.Management.Automation.WildcardPattern]::Escape($Name)
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName $escaped -ErrorAction SilentlyContinue)
    if (-not $rules) { return $null }
    foreach ($r in $rules) {
        [pscustomobject]@{
            DisplayName = $r.DisplayName
            Name        = $r.Name
            Action      = [string]$r.Action
            Direction   = [string]$r.Direction
            Enabled     = [string]$r.Enabled
            Profile     = [string]$r.Profile
            SourceType  = [string]$r.PolicyStoreSourceType   # Local / GroupPolicy / MDM / Dynamic ...
            Source      = $r.PolicyStoreSource
        }
    }
}

function Resolve-WFPFilter {
    param([string]$FilterId)
    $r = [ordered]@{
        FilterId = $FilterId; FilterName = $null; ProviderKey = $null; ProviderName = $null
        ProviderDescription = $null; LayerKey = $null; ActionType = $null; Owner = 'Unknown'; MatchedRule = $null
    }
    if (-not $FilterId -or $FilterId -eq '0') { $r.Owner = 'Unknown'; return [pscustomobject]$r }
    Write-Log "Resolving WFP filter runtime ID $FilterId..."

    $node = $null
    foreach ($kind in 'state', 'filters') {
        $doc = Get-WfpXml -Kind $kind
        if ($doc) { $node = $doc.SelectSingleNode("//item[filterId='$FilterId']"); if ($node) { break } }
    }
    if (-not $node) {
        Write-Log "Filter ID $FilterId not found in current WFP state (filter may have been removed since the drop)." 'WARN'
        return [pscustomobject]$r
    }
    $r.FilterName  = Get-NodeText $node 'displayData/name'
    $r.ProviderKey = Get-NodeText $node 'providerKey'
    $r.LayerKey    = Get-NodeText $node 'layerKey'
    $r.ActionType  = Get-NodeText $node 'action/type'
    if ($r.ProviderKey) {
        $r.ProviderKey = $r.ProviderKey.ToLowerInvariant()
        $prov = Get-WfpProviders | Where-Object { $_.ProviderKey -eq $r.ProviderKey } | Select-Object -First 1
        if ($prov) { $r.ProviderName = $prov.Name; $r.ProviderDescription = $prov.Description }
    }
    $r.MatchedRule = @(Find-FirewallRuleByName -Name $r.FilterName)
    if ($r.MatchedRule.Count -eq 0) { $r.MatchedRule = $null }
    $r.Owner = Get-FilterOwner -FilterName $r.FilterName -ProviderKey $r.ProviderKey -ProviderName $r.ProviderName `
                               -ProviderDescription $r.ProviderDescription -MatchedRule $r.MatchedRule
    return [pscustomobject]$r
}
#endregion

#region Host / network helpers
function Convert-DevicePathToDosPath {
    # Security events report \device\harddiskvolumeN\... which New-NetFirewallRule -Program cannot use.
    param([string]$Path)
    if (-not $Path -or $Path -notmatch '^\\device\\') { return $Path }
    if (-not $script:DeviceMap) {
        $script:DeviceMap = @{}
        if (-not ('FWBF.Native' -as [type])) {
            Add-Type -Namespace FWBF -Name Native -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern uint QueryDosDevice(string lpDeviceName, System.Text.StringBuilder lpTargetPath, int ucchMax);'
        }
        foreach ($d in [System.IO.DriveInfo]::GetDrives()) {
            $letter = $d.Name.Substring(0, 2)
            $sb = New-Object System.Text.StringBuilder 1024
            if ([FWBF.Native]::QueryDosDevice($letter, $sb, $sb.Capacity) -ne 0) {
                $script:DeviceMap[$sb.ToString().ToLowerInvariant()] = $letter
            }
        }
    }
    $lower = $Path.ToLowerInvariant()
    foreach ($dev in $script:DeviceMap.Keys) {
        if ($lower.StartsWith($dev + '\')) { return $script:DeviceMap[$dev] + $Path.Substring($dev.Length) }
    }
    return $Path
}

function Get-ProbeExecutable { (Get-Process -Id $PID).Path }

function Resolve-TargetAddress {
    param([string]$Target)
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($Target, [ref]$parsed)) { return $parsed.ToString() }
    try {
        # Without the Type filter, CNAME records come back first and have no IPAddress.
        $recs = @(Resolve-DnsName -Name $Target -ErrorAction Stop | Where-Object { $_.Type -eq 'A' -or $_.Type -eq 'AAAA' })
        if (-not $recs) { throw 'no A/AAAA records returned' }
        $a = @($recs | Where-Object { $_.Type -eq 'A' })
        $pick = if ($a) { $a[0].IPAddress } else { $recs[0].IPAddress }
        if ($recs.Count -gt 1) {
            Write-Log "$Target resolves to multiple addresses ($(@($recs.IPAddress) -join ', ')); testing $pick. The app may use a different one." 'WARN'
        }
        Write-Log "Resolved $Target -> $pick"
        return $pick
    } catch {
        Write-Log "DNS resolution failed for '$Target': $($_.Exception.Message)" 'ERROR'
        return $null
    }
}

function Test-IsCgnat {
    param([string]$Ip)
    $a = $null
    if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$a)) { return $false }
    if ($a.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $b = $a.GetAddressBytes()
    return ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)
}

function Get-EgressInfo {
    param([string]$IPAddress)
    $info = [ordered]@{
        InterfaceAlias = $null; InterfaceIndex = $null; InterfaceDescription = $null; SourceAddress = $null
        NextHop = $null; NetworkCategory = $null; FirewallProfile = $null; LooksLikeTunnel = $false
    }
    try {
        $route = @(Find-NetRoute -RemoteIPAddress $IPAddress -ErrorAction Stop)
        $addr = $route | Where-Object { $_.PSObject.Properties['IPAddress'] } | Select-Object -First 1
        $rt   = $route | Where-Object { $_.PSObject.Properties['NextHop'] }   | Select-Object -First 1
        $info.SourceAddress  = $addr.IPAddress
        $info.InterfaceIndex = $rt.InterfaceIndex
        $info.InterfaceAlias = $rt.InterfaceAlias
        $info.NextHop        = $rt.NextHop
        $nic = Get-NetAdapter -InterfaceIndex $rt.InterfaceIndex -IncludeHidden -ErrorAction SilentlyContinue
        if ($nic) { $info.InterfaceDescription = $nic.InterfaceDescription }
        $cp = Get-NetConnectionProfile -InterfaceIndex $rt.InterfaceIndex -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cp) { $info.NetworkCategory = [string]$cp.NetworkCategory }
        $info.FirewallProfile = switch ($info.NetworkCategory) {
            'DomainAuthenticated' { 'Domain' } 'Private' { 'Private' } 'Public' { 'Public' } default { $null }
        }
        $info.LooksLikeTunnel = ("$($info.InterfaceAlias) $($info.InterfaceDescription)" -match $script:TunnelAdapterPattern)
    } catch {
        Write-Log "Route lookup failed for ${IPAddress}: $($_.Exception.Message)" 'WARN'
    }
    return [pscustomobject]$info
}

function Get-EffectiveFirewallProfiles {
    # ActiveStore = what is actually enforced (GPO + MDM + local merged). The default PersistentStore
    # only shows local settings, which is misleading on GPO/Intune-managed machines.
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
        [pscustomobject]@{
            Name                    = [string]$p.Name
            Enabled                 = ([string]$p.Enabled -ne 'False')
            DefaultInbound          = if ([string]$p.DefaultInboundAction -eq 'Allow') { 'Allow' } else { 'Block' }
            DefaultOutbound         = if ([string]$p.DefaultOutboundAction -eq 'Block') { 'Block' } else { 'Allow' }
            AllowLocalFirewallRules = ([string]$p.AllowLocalFirewallRules -ne 'False')
            LogBlocked              = [string]$p.LogBlocked
            LogFileName             = $p.LogFileName
        }
    }
}

function Invoke-TncCheck {
    param([string]$IPAddress, [int]$Port)
    Write-Log "Running Test-NetConnection -ComputerName $IPAddress -Port $Port ..."
    try {
        $t = Test-NetConnection -ComputerName $IPAddress -Port $Port -InformationLevel Detailed -WarningAction SilentlyContinue -ErrorAction Stop
    } catch {
        Write-Log "Test-NetConnection failed: $($_.Exception.Message)" 'WARN'
        return $null
    }
    Add-Evidence ("Test-NetConnection: TcpTestSucceeded={0} PingSucceeded={1} Source={2} Interface={3} NextHop={4}" -f `
        $t.TcpTestSucceeded, $t.PingSucceeded, $t.SourceAddress.IPAddress, $t.InterfaceAlias, $t.NetRoute.NextHop)
    return $t
}

function Test-TcpPort {
    # Raw connect so the exact socket error can be classified (Test-NetConnection only returns True/False).
    param([string]$IPAddress, [int]$Port, [int]$TimeoutMs = 5000)
    $res = [ordered]@{ Status = 'Unknown'; SocketError = $null; ErrorCode = $null; ElapsedMs = 0; LocalEndpoint = $null }
    $ip = [System.Net.IPAddress]::Parse($IPAddress)
    $client = New-Object System.Net.Sockets.TcpClient($ip.AddressFamily)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $task = $client.ConnectAsync($ip, $Port)
        if ($task.Wait($TimeoutMs)) {
            $res.Status = 'Connected'
            $res.LocalEndpoint = [string]$client.Client.LocalEndPoint
        } else {
            $res.Status = 'TimedOut'
        }
    } catch {
        $ex = $_.Exception
        while ($ex -and -not ($ex -is [System.Net.Sockets.SocketException])) { $ex = $ex.InnerException }
        if ($ex) {
            $res.SocketError = [string]$ex.SocketErrorCode
            $res.ErrorCode   = $ex.ErrorCode
            $res.Status = switch ([string]$ex.SocketErrorCode) {
                'AccessDenied'       { 'LocalBlocked' }      # WSAEACCES 10013 = WFP ALE connect block on this host
                'ConnectionRefused'  { 'Refused' }           # 10061 = RST received
                'TimedOut'           { 'TimedOut' }          # 10060
                'HostUnreachable'    { 'HostUnreachable' }   # 10065
                'NetworkUnreachable' { 'NetworkUnreachable' }# 10051
                default              { 'Error' }
            }
        } else {
            $res.Status = 'Error'
            $res.SocketError = $_.Exception.Message
        }
    } finally {
        $sw.Stop()
        $res.ElapsedMs = $sw.ElapsedMilliseconds
        $client.Dispose()
    }
    return [pscustomobject]$res
}
#endregion

#region Drop evidence
function Get-WFPDropEvents {
    param(
        [string]$RemoteIP, [int]$Port,
        [ValidateSet('Outbound', 'Inbound')][string]$Direction,
        [datetime]$Since, [string]$AppPath
    )
    $ms = [int64][Math]::Ceiling(((Get-Date) - $Since).TotalMilliseconds) + 2000
    $conds = @()
    if ($RemoteIP -and $RemoteIP -ne 'Any') { $conds += "(Data[@Name='DestAddress']='$RemoteIP' or Data[@Name='SourceAddress']='$RemoteIP')" }
    if ($Port) { $conds += "(Data[@Name='DestPort']='$Port' or Data[@Name='SourcePort']='$Port')" }
    $xpath = "*[System[(EventID=5152 or EventID=5157) and TimeCreated[timediff(@SystemTime) <= $ms]]]"
    if ($conds.Count) { $xpath += ' and *[EventData[' + ($conds -join ' and ') + ']]' }

    $events = @(Get-WinEvent -LogName Security -FilterXPath $xpath -ErrorAction SilentlyContinue)
    $dirCode = if ($Direction -eq 'Inbound') { '%%14592' } else { '%%14593' }

    $out = foreach ($e in $events) {
        $x = [xml]$e.ToXml()
        $d = @{}
        foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
        if ($d['Direction'] -and $d['Direction'] -ne $dirCode) { continue }
        if ($d['Protocol'] -and $d['Protocol'] -ne '6') { continue }
        $app = Convert-DevicePathToDosPath $d['Application']
        if ($AppPath -and -not [string]::Equals($app, $AppPath, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        [pscustomobject]@{
            Source        = 'SecurityLog'
            TimeCreated   = $e.TimeCreated
            EventId       = $e.Id
            Direction     = $Direction
            Application   = $app
            ProcessId     = if ($d['ProcessID']) { $d['ProcessID'] } else { $d['ProcessId'] }
            SourceAddress = $d['SourceAddress']; SourcePort = $d['SourcePort']
            DestAddress   = $d['DestAddress'];   DestPort   = $d['DestPort']
            FilterId      = $d['FilterRTID']
            LayerName     = $(if ($script:LayerTokens.ContainsKey([string]$d['LayerName'])) { $script:LayerTokens[[string]$d['LayerName']] } else { $d['LayerName'] })
        }
    }
    return @($out)
}

function Get-WFPNetEventDrops {
    # Fallback when audit events are missing (e.g. GPO forces audit policy off). Best-effort XML parse.
    param([string]$RemoteIP, [int]$Port, [string]$Direction, [datetime]$Since)
    $path = Join-Path $script:WorkDir ("wfp_netevents_{0}.xml" -f [guid]::NewGuid().ToString('N'))
    $argList = @('wfp', 'show', 'netevents', "file=$path")
    if ($RemoteIP -and $RemoteIP -ne 'Any') { $argList += "remoteaddr=$RemoteIP" }
    if ($Port) { $argList += $(if ($Direction -eq 'Inbound') { "localport=$Port" } else { "remoteport=$Port" }) }
    Write-Log 'No audit events found; checking WFP net-event buffer (netsh wfp show netevents)...'
    & netsh.exe @argList | Out-Null
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    $out = @()
    try {
        $doc = New-Object System.Xml.XmlDocument
        $doc.Load($path)
        $sinceUtc = $Since.ToUniversalTime()
        foreach ($item in $doc.SelectNodes('//item[type]')) {
            $type = Get-NodeText $item 'type'
            if ($type -notmatch 'CLASSIFY_DROP') { continue }
            $time = [datetime]::MinValue
            $t = Get-NodeText $item 'header/timeCreated'
            if ($t -and [datetime]::TryParse($t, [ref]$time) -and $time.ToUniversalTime() -lt $sinceUtc) { continue }
            $app = Get-NodeText $item 'header/appId/asString'
            if ($app) { $app = Convert-DevicePathToDosPath ($app.Trim([char]0)) }
            $out += [pscustomobject]@{
                Source = 'WfpNetEvents'; TimeCreated = $time; EventId = $null; Direction = $Direction
                Application = $app; ProcessId = $null
                SourceAddress = $null; SourcePort = $null; DestAddress = $RemoteIP; DestPort = $Port
                FilterId = Get-NodeText $item 'classifyDrop/filterId'
                LayerName = Get-NodeText $item 'classifyDrop/layerId'
            }
        }
    } catch {
        Write-Log "Could not parse WFP net events: $($_.Exception.Message)" 'WARN'
    } finally {
        Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    }
    return @($out)
}

function Get-NetworkProtectionEvents {
    param([string[]]$Patterns, [datetime]$Since)
    $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1125, 1126; StartTime = $Since } -ErrorAction SilentlyContinue)
    $pats = @($Patterns | Where-Object { $_ -and $_ -ne 'Any' } | ForEach-Object { [regex]::Escape($_) })
    if (-not $pats) { return @() }
    $rx = ($pats -join '|')
    return @($ev | Where-Object { $_.Message -match $rx } |
        Select-Object TimeCreated, Id, @{ n = 'Mode'; e = { if ($_.Id -eq 1126) { 'Block' } else { 'Audit' } } }, Message)
}

function Get-DropAttribution {
    param([object[]]$Drops)
    $groups = @($Drops | Group-Object FilterId | Sort-Object Count -Descending)
    $primary = $groups[0]
    $filter = Resolve-WFPFilter -FilterId $primary.Name
    $latest = $primary.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
    if ($groups.Count -gt 1) {
        Write-Log "Drops came from $($groups.Count) different filters; attributing to the most frequent ($($primary.Name))." 'WARN'
    }
    return [pscustomobject]@{ Filter = $filter; Drop = $latest; Count = $primary.Count; FilterCount = $groups.Count }
}

function Get-VerdictFromFilter {
    param($Filter)
    $block = @($Filter.MatchedRule | Where-Object { $_ -and $_.Action -eq 'Block' })
    switch ($Filter.Owner) {
        'DefenderFirewall' { if ($block.Count) { return 'DEFENDER_EXPLICIT_BLOCK_RULE' } else { return 'DEFENDER_DEFAULT_POLICY' } }
        'BootTime'         { return 'DEFENDER_BOOT_TIME_FILTER' }
        'ServiceHardening' { return 'WINDOWS_SERVICE_HARDENING' }
        'IPsec'            { return 'WINDOWS_IPSEC_POLICY' }
        'OtherMicrosoft'   { return 'MICROSOFT_NON_FIREWALL_WFP' }
        'ThirdParty'       { return 'THIRD_PARTY_WFP' }
        default            { return 'LOCAL_WFP_DROP_UNATTRIBUTED' }
    }
}
#endregion

#region Rule analysis & recommendation
function Test-PortInSpec {
    param($Spec, [int]$Port)
    foreach ($s in @($Spec)) {
        $s = [string]$s
        if ($s -match '^\d+$' -and [int]$s -eq $Port) { return $true }
        if ($s -match '^(\d+)-(\d+)$' -and $Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) { return $true }
    }
    return $false
}

function Find-NearMissAllowRules {
    # Allow rules that mention this port but did not match (disabled, wrong profile/program/address).
    param([string]$Direction, [int]$Port)
    $prop = if ($Direction -eq 'Outbound') { 'RemotePort' } else { 'LocalPort' }
    $pf = @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -All -ErrorAction SilentlyContinue |
        Where-Object { ([string]$_.Protocol -eq 'TCP' -or [string]$_.Protocol -eq '6' -or [string]$_.Protocol -eq 'Any') -and (Test-PortInSpec $_.$prop $Port) })
    $out = foreach ($f in ($pf | Select-Object -First 50)) {
        $r = $f | Get-NetFirewallRule -ErrorAction SilentlyContinue
        if ($r -and [string]$r.Action -eq 'Allow' -and [string]$r.Direction -eq $Direction) {
            [pscustomobject]@{
                DisplayName   = $r.DisplayName
                Enabled       = [string]$r.Enabled
                Profile       = [string]$r.Profile
                Program       = ($r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue).Program
                RemoteAddress = (@(($r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue).RemoteAddress) -join ',')
                SourceType    = [string]$r.PolicyStoreSourceType
            }
        }
    }
    return @($out)
}

function Get-ListenerInfo {
    param([int]$Port)
    $l = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
    foreach ($x in $l) {
        $proc = Get-Process -Id $x.OwningProcess -ErrorAction SilentlyContinue
        $path = if ($x.OwningProcess -eq 4) { 'System' } elseif ($proc) { $proc.Path } else { $null }
        $svc = $null
        if ($path -match '\\svchost\.exe$') {
            $svc = @(Get-CimInstance Win32_Service -Filter "ProcessId = $($x.OwningProcess)" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
        }
        [pscustomobject]@{
            LocalAddress = $x.LocalAddress; LocalPort = $x.LocalPort; ProcessId = $x.OwningProcess
            Path = $path; Services = $svc
            LoopbackOnly = ($x.LocalAddress -eq '127.0.0.1' -or $x.LocalAddress -eq '::1')
        }
    }
}

function New-RuleRecommendation {
    param([string]$Direction, [string]$RemoteIP, [int]$Port, [string]$Program, [string]$Service, [string]$FwProfile)
    $notes = New-Object System.Collections.Generic.List[string]
    $dnRemote = if ($RemoteIP -and $RemoteIP -ne 'Any') { $RemoteIP } else { 'Any' }
    $p = [ordered]@{
        DisplayName   = "Allow $Direction TCP $Port $dnRemote"
        Direction     = $Direction
        Action        = 'Allow'
        Protocol      = 'TCP'
        RemoteAddress = $dnRemote
        Profile       = if ($FwProfile) { $FwProfile } else { 'Any' }
    }
    if ($Direction -eq 'Outbound') { $p.RemotePort = $Port } else { $p.LocalPort = $Port }
    if ($Program) {
        $p.Program = $Program
        if ($Service) { $p.Service = $Service }
        $leaf = if ($Program -eq 'System') { 'System' } else { Split-Path $Program -Leaf }
        $p.DisplayName += " ($leaf)"
    } else {
        $notes.Add('Rule is not program-scoped. For least privilege, re-run with -ApplicationPath so the rule is bound to the real application.')
    }
    if ($dnRemote -ne 'Any') {
        $notes.Add('Scoped to a single IP. If the destination is load-balanced/CDN-backed, use its subnet(s) or an FQDN dynamic keyword (requires MDE network protection) in production.')
    }
    $notes.Add('Promote via GPO / Intune Endpoint Security after local validation; if AllowLocalFirewallRules=False, local rules are ignored.')
    return [pscustomobject]@{ Params = $p; Command = (Format-NetFirewallRuleCommand $p); Notes = @($notes) }
}

function Format-NetFirewallRuleCommand {
    param($P)
    $parts = @('New-NetFirewallRule')
    foreach ($k in 'DisplayName', 'Direction', 'Action', 'Protocol', 'LocalPort', 'RemotePort', 'RemoteAddress', 'Program', 'Service', 'Profile') {
        if ($P.Contains($k) -and $P[$k] -and [string]$P[$k] -ne 'Any') {
            $v = ([string]($P[$k] -join ',')) -replace "'", "''"
            $parts += "-$k '$v'"
        }
    }
    return ($parts -join ' ')
}
#endregion

#region Temporary rule lifecycle
function Register-TempRuleExpiry {
    param([string]$RuleName, [datetime]$At)
    $taskName = "Expire-$RuleName"
    $cmd = "Remove-NetFirewallRule -Name '$RuleName' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName '$taskName' -TaskPath '$($script:TaskPath)' -Confirm:`$false"
    $action    = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
                    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command `"$cmd`""
    $trigger   = New-ScheduledTaskTrigger -Once -At $At
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $taskName -TaskPath $script:TaskPath -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings -Force | Out-Null
    Write-Log "Auto-removal task '$($script:TaskPath)$taskName' scheduled for $($At.ToString('yyyy-MM-dd HH:mm'))."
}

function New-TempFirewallRule {
    param($RuleParams, [int]$TtlMinutes)
    $name = 'FWBF-TEMP-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $p = @{}
    foreach ($k in $RuleParams.Keys) { if ($RuleParams[$k] -and [string]$RuleParams[$k] -ne 'Any') { $p[$k] = $RuleParams[$k] } }
    $p.Name    = $name
    $p.Group   = $script:TempRuleGroup
    $p.Enabled = 'True'
    $p.DisplayName = "TEMP $($RuleParams.DisplayName)"
    $expires = if ($TtlMinutes -gt 0) { (Get-Date).AddMinutes($TtlMinutes) } else { $null }
    $p.Description = "Temporary diagnostic rule created by Firewall Blame-Finder $script:ToolVersion on $(Get-Date -Format s) by $env:USERDOMAIN\$env:USERNAME. " +
        $(if ($expires) { "Auto-removal at $($expires.ToString('s'))." } else { 'No automatic expiry.' }) + " Log: $script:LogFile"
    Write-Log "Creating temporary rule $name ('$($p.DisplayName)')..." 'WARN'
    New-NetFirewallRule @p -ErrorAction Stop | Out-Null   # PersistentStore (local)
    if ($expires) { Register-TempRuleExpiry -RuleName $name -At $expires }
    return [pscustomobject]@{ Name = $name; DisplayName = $p.DisplayName; ExpiresAt = $expires }
}

function Remove-TempFirewallRule {
    param([string]$Name)
    Remove-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName "Expire-$Name" -TaskPath $script:TaskPath -Confirm:$false -ErrorAction SilentlyContinue
    if (Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue) { Write-Log "Rule $Name could NOT be removed - remove it manually!" 'ERROR' }
    else { Write-Log "Removed temporary rule $Name." }
}

function Remove-FWBFTempRules {
    $rules = @(Get-NetFirewallRule -Group $script:TempRuleGroup -ErrorAction SilentlyContinue)
    Write-Log "Found $($rules.Count) temporary rule(s) in group '$($script:TempRuleGroup)'."
    foreach ($r in $rules) { Write-Log "  $($r.Name) - $($r.DisplayName)"; Remove-TempFirewallRule -Name $r.Name }
    Get-ScheduledTask -TaskPath $script:TaskPath -ErrorAction SilentlyContinue |
        Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    Write-Log 'Cleanup complete.' 'SUCCESS'
}

function Get-MatchingEstablished {
    param([string]$Direction, [string]$RemoteIP, [int]$Port, [string]$AppPath, [datetime]$Since)
    $q = @{ State = 'Established'; ErrorAction = 'SilentlyContinue' }
    if ($Direction -eq 'Outbound') { $q.RemotePort = $Port } else { $q.LocalPort = $Port }
    if ($RemoteIP -and $RemoteIP -ne 'Any') { $q.RemoteAddress = $RemoteIP }
    $c = @(Get-NetTCPConnection @q | Where-Object { -not $Since -or $_.CreationTime -ge $Since })
    if ($AppPath) {
        $c = @($c | Where-Object {
            $pp = (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path
            $pp -and [string]::Equals($pp, $AppPath, [System.StringComparison]::OrdinalIgnoreCase)
        })
    }
    return $c
}

function Watch-Traffic {
    param([string]$Direction, [string]$RemoteIP, [int]$Port, [string]$AppPath, [int]$Seconds, [datetime]$Since)
    $deadline = (Get-Date).AddSeconds($Seconds)
    $drops = @(); $est = @()
    do {
        Start-Sleep -Seconds 2
        $drops = @(Get-WFPDropEvents -RemoteIP $RemoteIP -Port $Port -Direction $Direction -Since $Since -AppPath $AppPath)
        $est   = @(Get-MatchingEstablished -Direction $Direction -RemoteIP $RemoteIP -Port $Port -AppPath $AppPath -Since $Since)
        if ($drops.Count -or $est.Count) { break }
    } while ((Get-Date) -lt $deadline)
    return [pscustomobject]@{ Drops = $drops; Established = $est }
}

function Test-TemporaryFirewallRule {
    param($RuleParams, [string]$Direction, [string]$RemoteIP, [int]$Port, $ActiveProfile)
    $res = [ordered]@{ Outcome = 'Skipped'; RuleName = $null; RuleKept = $false; ExpiresAt = $null; Details = $null }
    Write-Log '--- TEMPORARY RULE VALIDATION ---' 'WARN'

    if ($ActiveProfile -and -not $ActiveProfile.AllowLocalFirewallRules) {
        $res.Details = "Profile '$($ActiveProfile.Name)' has AllowLocalFirewallRules=False (enforced by GPO/MDM). A local rule would be ignored, so a local test is meaningless. Test with a pilot GPO/Intune policy instead."
        Write-Log $res.Details 'WARN'
        return [pscustomobject]$res
    }

    $candidate = $null
    try {
        $candidate = New-TempFirewallRule -RuleParams $RuleParams -TtlMinutes $script:Config.TempRuleTTLMinutes
        $res.RuleName = $candidate.Name; $res.ExpiresAt = $candidate.ExpiresAt
        Start-Sleep -Seconds 2
        $probeExe = Get-ProbeExecutable
        $isAppScoped = $RuleParams.Contains('Program') -and $RuleParams.Program -and
                       -not [string]::Equals([string]$RuleParams.Program, $probeExe, [System.StringComparison]::OrdinalIgnoreCase)

        if ($Direction -eq 'Outbound') {
            # The probe runs as powershell.exe, which an app-scoped rule does not cover.
            # A short-lived twin rule for the probe verifies the network path; the app is then watched live.
            $probeRule = $null
            if ($isAppScoped) {
                $pp = [ordered]@{}; foreach ($k in $RuleParams.Keys) { $pp[$k] = $RuleParams[$k] }
                $pp.Program = $probeExe; $pp.Remove('Service'); $pp.DisplayName = "$($RuleParams.DisplayName) [probe]"
                $probeRule = New-TempFirewallRule -RuleParams $pp -TtlMinutes 15
                Start-Sleep -Seconds 2
            }
            $since = (Get-Date).AddSeconds(-1)
            $probe = Test-TcpPort -IPAddress $RemoteIP -Port $Port -TimeoutMs $script:Config.TimeoutMs
            Write-Log "Re-test with temporary rule: $($probe.Status) $($probe.SocketError) ($($probe.ElapsedMs) ms)"
            if ($probeRule) { Remove-TempFirewallRule -Name $probeRule.Name }

            if ($probe.Status -ne 'Connected') {
                Start-Sleep -Seconds 2
                $newDrops = @(Get-WFPDropEvents -RemoteIP $RemoteIP -Port $Port -Direction Outbound -Since $since)
                if ($newDrops.Count) {
                    $a = Get-DropAttribution $newDrops
                    Write-Log "Still dropped locally by '$($a.Filter.FilterName)' (owner: $($a.Filter.Owner), provider: $($a.Filter.ProviderName))." 'ERROR'
                } else {
                    Write-Log "No local drop this time - the remaining failure ($($probe.Status)) is beyond this host's firewall." 'ERROR'
                }
                $res.Outcome = 'Failed'; $res.Details = "Still $($probe.Status) with the allow rule in place."
                Write-Log 'VALIDATION FAILED - rolling back the temporary rule.' 'ERROR'
                Remove-TempFirewallRule -Name $candidate.Name
                return [pscustomobject]$res
            }
            Write-Log "Network path verified: ${RemoteIP}:$Port connects once Defender allows it." 'SUCCESS'

            if ($isAppScoped) {
                Write-Log ">>> Start or retry '$($RuleParams.Program)' NOW. Watching its traffic for $($script:Config.WatchSeconds)s..." 'WARN'
                $w = Watch-Traffic -Direction Outbound -RemoteIP $RemoteIP -Port $Port -AppPath $RuleParams.Program -Seconds $script:Config.WatchSeconds -Since (Get-Date)
                if ($w.Drops.Count) {
                    $a = Get-DropAttribution $w.Drops
                    Write-Log "App traffic still dropped by '$($a.Filter.FilterName)' (owner: $($a.Filter.Owner)). VALIDATION FAILED - rolling back." 'ERROR'
                    Remove-TempFirewallRule -Name $candidate.Name
                    $res.Outcome = 'Failed'; $res.Details = 'Application traffic still dropped with the rule in place.'
                    return [pscustomobject]$res
                }
                if ($w.Established.Count) {
                    $res.Outcome = 'Passed'; $res.Details = "Application established $($w.Established.Count) connection(s)."
                } else {
                    $res.Outcome = 'PassedPathOnly'; $res.Details = 'Network path verified; no application traffic was seen during the watch window.'
                }
            } else {
                $res.Outcome = 'Passed'; $res.Details = 'Probe connected with the rule in place.'
            }
        } else {
            Write-Log ">>> Trigger the connection from the client NOW. Watching inbound TCP $Port for $($script:Config.WatchSeconds)s..." 'WARN'
            $w = Watch-Traffic -Direction Inbound -RemoteIP $RemoteIP -Port $Port -Seconds $script:Config.WatchSeconds -Since (Get-Date)
            if ($w.Established.Count) {
                $res.Outcome = 'Passed'; $res.Details = "Inbound connection(s) established from $(@($w.Established.RemoteAddress | Select-Object -Unique) -join ', ')."
            } elseif ($w.Drops.Count) {
                $a = Get-DropAttribution $w.Drops
                Write-Log "Inbound still dropped by '$($a.Filter.FilterName)' (owner: $($a.Filter.Owner)). VALIDATION FAILED - rolling back." 'ERROR'
                Remove-TempFirewallRule -Name $candidate.Name
                $res.Outcome = 'Failed'; $res.Details = 'Inbound traffic still dropped with the rule in place.'
                return [pscustomobject]$res
            } else {
                Write-Log 'No inbound attempts were observed - result inconclusive. Rolling back the temporary rule.' 'WARN'
                Remove-TempFirewallRule -Name $candidate.Name
                $res.Outcome = 'Inconclusive'; $res.Details = 'No inbound traffic observed during the watch window.'
                return [pscustomobject]$res
            }
        }

        $res.RuleKept = $true
        Write-Log "VALIDATION $($res.Outcome.ToUpper()): $($res.Details)" 'SUCCESS'
        if ($candidate.ExpiresAt) {
            Write-Log "Temporary rule $($candidate.Name) stays active until $($candidate.ExpiresAt.ToString('yyyy-MM-dd HH:mm')), then auto-removes. Promote the recommended rule to GPO/Intune for production." 'SUCCESS'
        } else {
            Write-Log "Temporary rule $($candidate.Name) stays active with NO expiry. Remove later with -RemoveTempRules." 'WARN'
        }
    } catch {
        Write-Log "Error during rule validation: $($_.Exception.Message)" 'ERROR'
        if ($candidate) { Write-Log 'Rolling back after error...' 'WARN'; Remove-TempFirewallRule -Name $candidate.Name }
        $res.Outcome = 'Error'; $res.Details = $_.Exception.Message
    }
    return [pscustomobject]$res
}
#endregion

#region Diagnosis
function Set-Verdict {
    param([string]$Code, [string]$Detail)
    $info = $script:VerdictInfo[$Code]
    $script:CurrentReport.Verdict = $Code
    $script:CurrentReport.Blame   = $info.Blame
    $script:CurrentReport.Summary = if ($Detail) { "$($info.Text) $Detail" } else { $info.Text }
}

function Complete-Report {
    $r = $script:CurrentReport
    $r.Finished = (Get-Date).ToString('o')
    Write-Log ('-' * 70)
    $level = if ($r.Verdict -eq 'NO_ISSUE') { 'SUCCESS' } else { 'VERDICT' }
    Write-Log "VERDICT: $($r.Verdict)  |  Responsible: $($r.Blame)" $level
    Write-Log "$($r.Summary)" $level
    if ($r.Recommendation) {
        Write-Log "RECOMMENDED RULE: $($r.Recommendation.Command)" 'SUCCESS'
        foreach ($n in $r.Recommendation.Notes) { Write-Log "  note: $n" }
    }
    if ($r.RemediationTest) { Write-Log "Temporary rule test: $($r.RemediationTest.Outcome) - $($r.RemediationTest.Details)" }
    $json = [System.IO.Path]::ChangeExtension($script:LogFile, ('{0}.json' -f (Get-Date -Format 'HHmmss')))
    try { $r | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $json -Encoding UTF8; Write-Log "Evidence report: $json" } catch { Write-Log "Could not write JSON report: $($_.Exception.Message)" 'WARN' }
    Write-Log "Log: $script:LogFile"
    Write-Log ('=' * 70)
    return [pscustomobject]$r
}

function Invoke-FirewallDiagnosis {
    param(
        [string]$TargetAddress,
        [int]$TargetPort,
        [ValidateSet('Outbound', 'Inbound')][string]$TrafficDirection = 'Outbound',
        [string]$AppPath,
        [bool]$RunRemediationTest
    )
    Clear-WfpCache
    $script:CurrentReport = [ordered]@{
        Tool = "Firewall Blame-Finder $script:ToolVersion"; Computer = $env:COMPUTERNAME; Started = (Get-Date).ToString('o'); Finished = $null
        Target = $TargetAddress; ResolvedIP = $null; Port = $TargetPort; Direction = $TrafficDirection; Application = $AppPath
        Verdict = 'UNDETERMINED'; Blame = $null; Summary = $null
        Evidence = New-Object System.Collections.Generic.List[string]
        Egress = $null; ActiveProfile = $null; ThirdPartyProviders = $null; Probe = $null
        BlockingFilter = $null; NearMissAllowRules = $null; Recommendation = $null; RemediationTest = $null
        LogFile = $script:LogFile
    }
    $rep = $script:CurrentReport
    $cfg = $script:Config
    $probeExe = Get-ProbeExecutable

    Write-Log ('=' * 70)
    Write-Log "Firewall Blame-Finder $script:ToolVersion | $TrafficDirection TCP | target '$TargetAddress' port $TargetPort"

    if ($AppPath) {
        if (Test-Path -LiteralPath $AppPath -PathType Leaf) { $AppPath = (Resolve-Path -LiteralPath $AppPath).ProviderPath; $rep.Application = $AppPath }
        else { Write-Log "Application path not found: $AppPath (still used for matching and rule scoping)." 'WARN' }
    }

    # --- 1. Services -------------------------------------------------------------
    foreach ($svc in 'BFE', 'MpsSvc') {
        $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
        Add-Evidence "Service ${svc}: $(if ($s) { $s.Status } else { 'not found' })"
    }

    # --- 2. Target ------------------------------------------------------------------
    if ($TrafficDirection -eq 'Inbound' -and (-not $TargetAddress -or $TargetAddress -eq 'Any')) { $ip = 'Any' }
    else {
        $ip = Resolve-TargetAddress $TargetAddress
        if (-not $ip) { Set-Verdict 'UNDETERMINED' 'DNS resolution failed.'; return (Complete-Report) }
    }
    $rep.ResolvedIP = $ip
    if ($ip -ne 'Any' -and (Test-IsCgnat $ip)) {
        Add-Evidence "$ip is in 100.64.0.0/10 - typical of ZTNA synthetic IPs (e.g. Zscaler ZPA) or CGNAT. The ZTNA client owns this path."
    }

    # --- 3. Effective firewall state ------------------------------------------------
    $profiles = @(Get-EffectiveFirewallProfiles)
    foreach ($p in $profiles) {
        Add-Evidence ("Profile {0}: Enabled={1} DefaultIn={2} DefaultOut={3} AllowLocalRules={4} (ActiveStore)" -f $p.Name, $p.Enabled, $p.DefaultInbound, $p.DefaultOutbound, $p.AllowLocalFirewallRules)
    }
    $egress = $null; $activeProfile = $null
    if ($ip -ne 'Any') {
        $egress = Get-EgressInfo $ip
        $rep.Egress = $egress
        Add-Evidence ("Egress: interface '{0}' ({1}), source {2}, next hop {3}, network category {4}" -f $egress.InterfaceAlias, $egress.InterfaceDescription, $egress.SourceAddress, $egress.NextHop, $egress.NetworkCategory)
        if ($egress.LooksLikeTunnel) { Add-Evidence "Egress interface looks like a VPN/ZTNA tunnel - that client's policy applies to this flow." }
        if ($egress.FirewallProfile) { $activeProfile = $profiles | Where-Object { $_.Name -eq $egress.FirewallProfile } | Select-Object -First 1 }
    }
    if ($activeProfile) {
        $rep.ActiveProfile = $activeProfile
        if (-not $activeProfile.Enabled) { Add-Evidence "Defender Firewall is DISABLED on the '$($activeProfile.Name)' profile - its rules cannot be blocking this flow." }
        if (-not $activeProfile.AllowLocalFirewallRules) { Add-Evidence "AllowLocalFirewallRules=False on '$($activeProfile.Name)': local rules are ignored; only GPO/MDM rules apply." }
    }

    # --- 4. Third-party WFP inventory -----------------------------------------------
    $tp = @(Get-ThirdPartyWFPProviders)
    if (-not (Get-WfpXml -Kind state)) {
        $rep.ThirdPartyProviders = $null
        Add-Evidence 'Third-party WFP inventory UNAVAILABLE (state export could not be read) - absence of VPN/EDR providers is NOT proven.'
    } else {
        $rep.ThirdPartyProviders = @($tp | Select-Object Name, ProviderKey, ServiceName, Filters, Callouts)
        Add-Evidence "WFP providers registered: $(@(Get-WfpProviders).Count) total, $($tp.Count) non-Microsoft."
        if ($tp.Count) {
            foreach ($t in $tp) { Add-Evidence ("3rd-party WFP provider: '{0}' key={1} service={2} filters={3} callouts={4}" -f $t.Name, $t.ProviderKey, $t.ServiceName, $t.Filters, $t.Callouts) }
        } else { Add-Evidence 'No third-party WFP providers registered.' }
    }

    $lookbackSince = (Get-Date).AddMinutes(-$cfg.LookbackMinutes)
    $drops = @()
    $attribution = $null

    if ($TrafficDirection -eq 'Outbound') {
        # --- 5a. Live test -------------------------------------------------------------
        $since = (Get-Date).AddSeconds(-2)
        $tnc = Invoke-TncCheck -IPAddress $ip -Port $TargetPort
        $probe = Test-TcpPort -IPAddress $ip -Port $TargetPort -TimeoutMs $cfg.TimeoutMs
        $rep.Probe = $probe
        Add-Evidence (("Socket probe (as {0}): {1} {2}" -f (Split-Path $probeExe -Leaf), $probe.Status, $probe.SocketError).TrimEnd() + " in $($probe.ElapsedMs) ms")
        $connected = ($probe.Status -eq 'Connected') -or ($tnc -and $tnc.TcpTestSucceeded)

        if (-not $connected) {
            Start-Sleep -Seconds 3   # let the Security log flush
            $drops = @(Get-WFPDropEvents -RemoteIP $ip -Port $TargetPort -Direction Outbound -Since $since)
            if (-not $drops.Count) { $drops = @(Get-WFPNetEventDrops -RemoteIP $ip -Port $TargetPort -Direction Outbound -Since $since) }
        }
        $appDrops = @()
        if ($AppPath -and -not [string]::Equals($AppPath, $probeExe, [System.StringComparison]::OrdinalIgnoreCase)) {
            $appDrops = @(Get-WFPDropEvents -RemoteIP $ip -Port $TargetPort -Direction Outbound -Since $lookbackSince -AppPath $AppPath)
            Add-Evidence "Drops attributed to $(Split-Path $AppPath -Leaf) in the last $($cfg.LookbackMinutes) min: $($appDrops.Count)"
            if ($connected -and $appDrops.Count) {
                Add-Evidence 'The PowerShell probe connects but the application is blocked: an app-scoped rule or app-specific policy is involved.'
                $drops = $appDrops
            }
        }
        $np = @(Get-NetworkProtectionEvents -Patterns @($ip, $TargetAddress) -Since $lookbackSince)
        foreach ($n in $np) { Add-Evidence "MDE Network Protection event $($n.Id) ($($n.Mode)) at $($n.TimeCreated)" }

        # --- 6a. Decide ---------------------------------------------------------------
        if ($drops.Count) {
            $attribution = Get-DropAttribution $drops
        } elseif ($connected) {
            $detail = ''
            if ($egress -and $egress.LooksLikeTunnel) { $detail = 'Caution: the flow uses a VPN/ZTNA adapter. Some ZTNA clients complete the TCP handshake locally, so success here does not prove the far end is reachable.' }
            Set-Verdict 'NO_ISSUE' $detail
        } elseif (@($np | Where-Object { $_.Mode -eq 'Block' }).Count) {
            Set-Verdict 'DEFENDER_NETWORK_PROTECTION'
        } else {
            switch ($probe.Status) {
                'LocalBlocked'       { Set-Verdict 'LOCAL_WFP_DROP_UNATTRIBUTED' 'The socket got WSAEACCES (10013), which means WFP blocked it on this host, but no drop event was available to name the filter.' }
                'Refused'            { Set-Verdict 'DESTINATION_REFUSED' }
                'HostUnreachable'    { Set-Verdict 'NETWORK_UNREACHABLE' }
                'NetworkUnreachable' { Set-Verdict 'NETWORK_UNREACHABLE' }
                'TimedOut' {
                    $ping = if ($tnc) { " Ping succeeded=$($tnc.PingSucceeded)." } else { '' }
                    if ($egress -and $egress.LooksLikeTunnel) { Set-Verdict 'TUNNEL_OR_UPSTREAM_SILENT_DROP' $ping }
                    else { Set-Verdict 'UPSTREAM_OR_DESTINATION_SILENT_DROP' $ping }
                }
                default { Set-Verdict 'UNDETERMINED' "Socket result: $($probe.Status) $($probe.SocketError)." }
            }
        }
    } else {
        # --- 5b. Inbound -----------------------------------------------------------------
        $listeners = @(Get-ListenerInfo -Port $TargetPort)
        foreach ($l in $listeners) {
            Add-Evidence ("Listener: {0}:{1} PID {2} {3} {4}" -f $l.LocalAddress, $l.LocalPort, $l.ProcessId, $l.Path, $(if ($l.Services) { "services: $($l.Services -join ',')" } else { '' }))
        }
        $exposed = @($listeners | Where-Object { -not $_.LoopbackOnly })

        $drops = @(Get-WFPDropEvents -RemoteIP $ip -Port $TargetPort -Direction Inbound -Since $lookbackSince)
        $est   = @(Get-MatchingEstablished -Direction Inbound -RemoteIP $ip -Port $TargetPort -Since $lookbackSince)
        Add-Evidence "Last $($cfg.LookbackMinutes) min: $($drops.Count) inbound drop event(s), $($est.Count) new established connection(s)."

        if (-not $drops.Count -and -not $est.Count -and $exposed.Count) {
            Write-Log ">>> No recent inbound activity. Trigger the connection from the client NOW - watching for $($cfg.WatchSeconds)s..." 'WARN'
            $w = Watch-Traffic -Direction Inbound -RemoteIP $ip -Port $TargetPort -Seconds $cfg.WatchSeconds -Since (Get-Date)
            $drops = @($w.Drops); $est = @($w.Established)
            if (-not $drops.Count -and -not $est.Count) {
                $drops = @(Get-WFPNetEventDrops -RemoteIP $ip -Port $TargetPort -Direction Inbound -Since $lookbackSince)
            }
        }

        if (-not $listeners.Count) {
            Set-Verdict 'INBOUND_NO_LISTENER' $(if ($drops.Count) { "($($drops.Count) drop event(s) also recorded - fix the service first.)" } else { '' })
        } elseif (-not $exposed.Count) {
            Set-Verdict 'INBOUND_LISTENER_LOOPBACK_ONLY'
        } elseif ($drops.Count) {
            $attribution = Get-DropAttribution $drops
        } elseif ($est.Count) {
            Set-Verdict 'NO_ISSUE' "Inbound connection(s) established from $(@($est.RemoteAddress | Select-Object -Unique) -join ', ')."
        } else {
            Set-Verdict 'INBOUND_NOT_REACHING_HOST'
        }
    }

    # --- 7. Attribute a local drop ------------------------------------------------------
    if ($attribution) {
        $f = $attribution.Filter
        $d = $attribution.Drop
        $rep.BlockingFilter = $f
        Add-Evidence ("WFP drop: event {0} at {1}, {2} drop(s), app '{3}', layer '{4}', FilterRTID {5}" -f $d.EventId, $d.TimeCreated, $attribution.Count, $d.Application, $d.LayerName, $d.FilterId)
        Add-Evidence ("Blocking filter: '{0}' | provider '{1}' ({2}) | layer {3} | action {4} | owner {5}" -f $f.FilterName, $f.ProviderName, $f.ProviderKey, $f.LayerKey, $f.ActionType, $f.Owner)
        $verdict = Get-VerdictFromFilter $f

        switch ($verdict) {
            'DEFENDER_EXPLICIT_BLOCK_RULE' {
                $br = @($f.MatchedRule | Where-Object { $_.Action -eq 'Block' })
                foreach ($b in $br) { Add-Evidence "Block rule: '$($b.DisplayName)' [$($b.Name)] source=$($b.SourceType) $($b.Source) profile=$($b.Profile)" }
                $src = (@($br.SourceType) | Select-Object -Unique) -join '/'
                Set-Verdict $verdict "Rule source: $src. Change it there - inspect with: Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName '$($br[0].DisplayName)' | Format-List *"
            }
            'DEFENDER_DEFAULT_POLICY' {
                $near = @(Find-NearMissAllowRules -Direction $TrafficDirection -Port $TargetPort)
                $rep.NearMissAllowRules = $near
                foreach ($n in $near) { Add-Evidence ("Near-miss allow rule: '{0}' Enabled={1} Profile={2} Program={3} Remote={4} Source={5}" -f $n.DisplayName, $n.Enabled, $n.Profile, $n.Program, $n.RemoteAddress, $n.SourceType) }
                if ($near.Count) { Add-Evidence 'An allow rule for this port exists but did not match - check Enabled/Profile/Program/RemoteAddress above before adding a new rule.' }

                # Choose the program for a least-privilege rule (never the PowerShell probe)
                $program = $null; $service = $null
                if ($AppPath) { $program = $AppPath }
                elseif ($TrafficDirection -eq 'Inbound' -and $exposed.Count -and $exposed[0].Path) {
                    $program = $exposed[0].Path
                    if (@($exposed[0].Services).Count -eq 1) { $service = @($exposed[0].Services)[0] }
                }
                elseif ($d.Application -and $d.Application -notmatch '\\(powershell|pwsh)\.exe$' -and
                        -not [string]::Equals($d.Application, $probeExe, [System.StringComparison]::OrdinalIgnoreCase)) { $program = $d.Application }
                $fwProfile = if ($activeProfile) { $activeProfile.Name } else { $null }
                $rep.Recommendation = New-RuleRecommendation -Direction $TrafficDirection -RemoteIP $ip -Port $TargetPort -Program $program -Service $service -FwProfile $fwProfile
                Set-Verdict $verdict
            }
            'THIRD_PARTY_WFP' { Set-Verdict $verdict "Culprit: '$($f.ProviderName)' filter '$($f.FilterName)'. Check that VPN / ZTNA / EDR policy." }
            default { Set-Verdict $verdict "Filter: '$($f.FilterName)', provider '$($f.ProviderName)'." }
        }
    }

    # --- 8. Optional temporary rule test --------------------------------------------------
    if ($RunRemediationTest) {
        if ($rep.Verdict -eq 'DEFENDER_DEFAULT_POLICY' -and $rep.Recommendation) {
            $rep.RemediationTest = Test-TemporaryFirewallRule -RuleParams $rep.Recommendation.Params -Direction $TrafficDirection -RemoteIP $ip -Port $TargetPort -ActiveProfile $activeProfile
        } elseif ($rep.Verdict -eq 'DEFENDER_EXPLICIT_BLOCK_RULE') {
            Write-Log 'Auto-test skipped: an explicit block rule wins over any allow rule, so a temporary allow rule cannot fix it.' 'WARN'
        } else {
            Write-Log 'Auto-test skipped: Defender Firewall default policy is not the cause, so an allow rule would not help.'
        }
    }

    return (Complete-Report)
}
#endregion

#region GUI
function Start-DiagnosisJob {
    param([string]$Target, [int]$Port, [string]$Direction, [string]$App, [bool]$AutoFix)
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $iss.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass
    foreach ($fn in $script:CoreFunctionNames) {
        $def = (Get-Item -LiteralPath "function:$fn").Definition
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($fn, $def)))
    }
    foreach ($v in $script:SharedVariableNames) {
        $val = Get-Variable -Name $v -Scope Script -ValueOnly
        $iss.Variables.Add((New-Object System.Management.Automation.Runspaces.SessionStateVariableEntry($v, $val, $null)))
    }
    $rs = [runspacefactory]::CreateRunspace($iss)
    $rs.Open()
    $ps = [powershell]::Create()
    $ps.Runspace = $rs
    $null = $ps.AddScript({
        param($Target, $Port, $Direction, $App, $AutoFix)
        try { Invoke-FirewallDiagnosis -TargetAddress $Target -TargetPort $Port -TrafficDirection $Direction -AppPath $App -RunRemediationTest $AutoFix | Out-Null }
        catch { Write-Log "Unhandled error: $($_.Exception.Message)" 'ERROR' }
    }.ToString()).AddArgument($Target).AddArgument($Port).AddArgument($Direction).AddArgument($App).AddArgument($AutoFix)
    return [pscustomobject]@{ PowerShell = $ps; Runspace = $rs; Handle = $ps.BeginInvoke() }
}

function Show-DiagnosticGUI {
    if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
        Write-Log 'The GUI needs an STA thread. Re-run with: powershell.exe -STA -File .\Firewall-BlameFinder.ps1 -GUI' 'ERROR'
        return
    }
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

    [xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Firewall Blame-Finder v2" Height="680" Width="900"
        WindowStartupLocation="CenterScreen" Background="#1E1E2E" Foreground="#CDD6F4" FontFamily="Segoe UI">
    <Grid Margin="15">
        <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <Border Grid.Row="0" Background="#313244" CornerRadius="6" Padding="12" Margin="0,0,0,12">
            <StackPanel>
                <TextBlock Text="Defender Firewall &amp; WFP Root-Cause Analyzer" FontSize="18" FontWeight="Bold" Foreground="#89B4FA"/>
                <TextBlock Text="Separates Defender Firewall blocks from VPN / ZTNA / EDR filters, MDE Network Protection, and destination / upstream drops." FontSize="12" Foreground="#A6ADC8" Margin="0,3,0,0" TextWrapping="Wrap"/>
            </StackPanel>
        </Border>

        <Grid Grid.Row="1" Margin="0,0,0,12">
            <Grid.ColumnDefinitions>
                <ColumnDefinition Width="2*"/>
                <ColumnDefinition Width="0.8*"/>
                <ColumnDefinition Width="1.1*"/>
                <ColumnDefinition Width="2.2*"/>
            </Grid.ColumnDefinitions>
            <StackPanel Grid.Column="0" Margin="0,0,8,0">
                <TextBlock Text="Destination (out) / Client IP or blank (in):" Margin="0,0,0,4" FontWeight="SemiBold"/>
                <TextBox Name="txtTarget" Height="30" Padding="5" Background="#313244" Foreground="White" BorderBrush="#45475A"/>
            </StackPanel>
            <StackPanel Grid.Column="1" Margin="0,0,8,0">
                <TextBlock Text="TCP Port:" Margin="0,0,0,4" FontWeight="SemiBold"/>
                <TextBox Name="txtPort" Height="30" Padding="5" Background="#313244" Foreground="White" BorderBrush="#45475A"/>
            </StackPanel>
            <StackPanel Grid.Column="2" Margin="0,0,8,0">
                <TextBlock Text="Direction:" Margin="0,0,0,4" FontWeight="SemiBold"/>
                <ComboBox Name="cmbDirection" Height="30" Padding="5" SelectedIndex="0">
                    <ComboBoxItem Content="Outbound"/>
                    <ComboBoxItem Content="Inbound"/>
                </ComboBox>
            </StackPanel>
            <StackPanel Grid.Column="3">
                <TextBlock Text="Application path (recommended):" Margin="0,0,0,4" FontWeight="SemiBold"/>
                <TextBox Name="txtApp" Height="30" Padding="5" Background="#313244" Foreground="White" BorderBrush="#45475A"/>
            </StackPanel>
        </Grid>

        <DockPanel Grid.Row="2" Margin="0,0,0,12" LastChildFill="False">
            <CheckBox Name="chkAutoTest" DockPanel.Dock="Left" VerticalAlignment="Center" Foreground="#F9E2AF" Margin="0,0,16,0"
                      Content="If Defender default policy is the cause: apply temporary allow rule, validate, auto-rollback on failure"/>
            <Button Name="btnRun" DockPanel.Dock="Right" Content="Run Diagnostics" Width="140" Height="34" Background="#89B4FA" Foreground="#11111B" FontWeight="Bold"/>
            <Button Name="btnCleanup" DockPanel.Dock="Right" Content="Remove Temp Rules" Width="140" Height="34" Margin="0,0,8,0" Background="#45475A" Foreground="White"/>
        </DockPanel>

        <TextBox Name="txtLog" Grid.Row="3" Background="#11111B" Foreground="#A6E3A1" FontFamily="Consolas" FontSize="12"
                 IsReadOnly="True" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" TextWrapping="Wrap" Padding="8" BorderBrush="#45475A"/>

        <DockPanel Grid.Row="4" Margin="0,10,0,0">
            <Button Name="btnOpenLogs" DockPanel.Dock="Right" Content="Open Log Folder" Width="120" Height="26" Background="#45475A" Foreground="White"/>
            <TextBlock Name="lblLogPath" Text="Log File: Ready" Foreground="#A6ADC8" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
        </DockPanel>
    </Grid>
</Window>
'@

    $window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
    $ui = @{}
    foreach ($n in 'txtTarget', 'txtPort', 'cmbDirection', 'txtApp', 'chkAutoTest', 'btnRun', 'btnCleanup', 'btnOpenLogs', 'txtLog', 'lblLogPath') {
        $ui[$n] = $window.FindName($n)
    }
    $ui.lblLogPath.Text = "Log File: $script:LogFile"
    $script:UI_Queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
    $script:GuiJob = $null

    # UI thread drains the log queue and watches the background job - the window never freezes.
    $timer = New-Object System.Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(200)
    $timer.Add_Tick({
        $line = $null; $added = $false
        while ($script:UI_Queue.TryDequeue([ref]$line)) { $ui.txtLog.AppendText($line + "`r`n"); $added = $true }
        if ($added) { $ui.txtLog.ScrollToEnd() }
        if ($script:GuiJob -and $script:GuiJob.Handle.IsCompleted) {
            try { $null = $script:GuiJob.PowerShell.EndInvoke($script:GuiJob.Handle) } catch { Write-Log "Background job error: $($_.Exception.Message)" 'ERROR' }
            foreach ($e in $script:GuiJob.PowerShell.Streams.Error) { Write-Log "Background error: $e" 'ERROR' }
            $script:GuiJob.PowerShell.Dispose(); $script:GuiJob.Runspace.Dispose(); $script:GuiJob = $null
            $ui.btnRun.IsEnabled = $true; $ui.btnRun.Content = 'Run Diagnostics'; $ui.btnCleanup.IsEnabled = $true
        }
    })
    $timer.Start()

    $ui.btnOpenLogs.Add_Click({ Start-Process explorer.exe $script:LogDirectory })

    $ui.btnCleanup.Add_Click({
        $answer = [System.Windows.MessageBox]::Show("Remove all rules in group '$($script:TempRuleGroup)'?", 'Confirm cleanup', 'YesNo', 'Question')
        if ($answer -eq 'Yes') { Remove-FWBFTempRules }
    })

    $ui.btnRun.Add_Click({
        $target = $ui.txtTarget.Text.Trim()
        $dir = [string]$ui.cmbDirection.SelectedItem.Content
        $portNum = 0
        if (-not [int]::TryParse($ui.txtPort.Text.Trim(), [ref]$portNum) -or $portNum -lt 1 -or $portNum -gt 65535) {
            [System.Windows.MessageBox]::Show('Enter a TCP port between 1 and 65535.', 'Input Error', 'OK', 'Warning') | Out-Null; return
        }
        if ($dir -eq 'Outbound' -and -not $target) {
            [System.Windows.MessageBox]::Show('Outbound mode needs a destination IP or hostname.', 'Input Error', 'OK', 'Warning') | Out-Null; return
        }
        if (-not $target) { $target = 'Any' }
        $ui.btnRun.IsEnabled = $false; $ui.btnRun.Content = 'Analyzing...'; $ui.btnCleanup.IsEnabled = $false
        $script:GuiJob = Start-DiagnosisJob -Target $target -Port $portNum -Direction $dir -App $ui.txtApp.Text.Trim() -AutoFix ([bool]$ui.chkAutoTest.IsChecked)
    })

    $window.Add_Closing({
        if ($script:GuiJob) {
            Write-Log 'Window closed while a test was running; stopping it. Any temporary rule will still auto-expire.' 'WARN'
            try { $script:GuiJob.PowerShell.Stop() } catch { }
        }
        $timer.Stop()
    })

    $null = $window.ShowDialog()
    $script:UI_Queue = $null
}
#endregion

#region Main
$exitCode = 0
try {
    $script:LogDirectory     = $LogDirectory
    $script:WorkDir          = Join-Path (Split-Path $LogDirectory -Parent) 'Work'
    foreach ($dir in $script:LogDirectory, $script:WorkDir) {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    }
    $script:SessionTimestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $script:LogFile          = Join-Path $script:LogDirectory "FW_Diag_$($script:SessionTimestamp).log"
    $script:LogLock          = New-Object object
    $script:UI_Queue         = $null
    $script:Config = @{
        TempRuleTTLMinutes = $TempRuleTTLMinutes
        LookbackMinutes    = $LookbackMinutes
        WatchSeconds       = $WatchSeconds
        TimeoutMs          = $TimeoutMs
    }

    if ($PSCmdlet.ParameterSetName -eq 'Cleanup') {
        Remove-FWBFTempRules
    } else {
        Enable-WFPAuditing
        if ($GUI -or (-not $RemoteAddress -and -not $Port)) {
            Show-DiagnosticGUI
        } elseif (-not $Port -or ($Direction -eq 'Outbound' -and -not $RemoteAddress)) {
            Write-Log 'CLI mode needs -Port, plus -RemoteAddress for Outbound.' 'ERROR'
            $exitCode = 1
        } else {
            $result = Invoke-FirewallDiagnosis -TargetAddress $RemoteAddress -TargetPort $Port -TrafficDirection $Direction `
                        -AppPath $ApplicationPath -RunRemediationTest ([bool]$AutoTestFix)
            $exitCode = $script:VerdictInfo[$result.Verdict].Exit
        }
    }
} catch {
    Write-Log "Fatal error: $($_.Exception.Message)" 'ERROR'
    $exitCode = 1
} finally {
    if (-not $KeepAuditPolicy) { Restore-WFPAuditing }
}
exit $exitCode
#endregion
