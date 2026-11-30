# MFA-Analyzer
#
# @author:    Martin Willing
# @copyright: Copyright (c) 2026 Martin Willing. All rights reserved. Licensed under the MIT license.
# @contact:   Any feedback or suggestions are always welcome and much appreciated - mwilling@lethal-forensics.com
# @url:       https://lethal-forensics.com/
# @date:      2026-11-30
#
#
# ██╗     ███████╗████████╗██╗  ██╗ █████╗ ██╗      ███████╗ ██████╗ ██████╗ ███████╗███╗   ██╗███████╗██╗ ██████╗███████╗
# ██║     ██╔════╝╚══██╔══╝██║  ██║██╔══██╗██║      ██╔════╝██╔═══██╗██╔══██╗██╔════╝████╗  ██║██╔════╝██║██╔════╝██╔════╝
# ██║     █████╗     ██║   ███████║███████║██║█████╗█████╗  ██║   ██║██████╔╝█████╗  ██╔██╗ ██║███████╗██║██║     ███████╗
# ██║     ██╔══╝     ██║   ██╔══██║██╔══██║██║╚════╝██╔══╝  ██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║╚════██║██║██║     ╚════██║
# ███████╗███████╗   ██║   ██║  ██║██║  ██║███████╗ ██║     ╚██████╔╝██║  ██║███████╗██║ ╚████║███████║██║╚██████╗███████║
# ╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚══════╝╚═╝ ╚═════╝╚══════╝
#
#
# Dependencies:
#
# ImportExcel v7.8.10 (2024-10-21)
# https://github.com/dfinke/ImportExcel
#
#
# Tested on Windows 11 Pro (x64) Version 26H2 (10.0.26300.9974) and PowerShell 5.1 (5.1.26100.9818)
# Tested on Windows 11 Pro (x64) Version 26H2 (10.0.26300.9974) and PowerShell 7.7.0
#
#
#############################################################################################################################################################################################
#############################################################################################################################################################################################

<#
.SYNOPSIS
  MFA-Analyzer - Automated Analysis of Authentication Methods and User Registration Details for DFIR

.DESCRIPTION
  MFA-Analyzer.ps1 is a PowerShell script utilized to simplify the analysis of the MFA Status (Authentication Methods) and the User Registration Details of all users extracted via "Microsoft Extractor Suite" by Invictus Incident Response.

  https://github.com/invictus-ir/Microsoft-Extractor-Suite (Microsoft-Extractor-Suite v4.1.0)

  https://microsoft-365-extractor-suite.readthedocs.io/en/latest/functionality/Azure/GetUserInfo.html#retrieves-mfa-status

.PARAMETER OutputDir
  Specifies the output directory. Default is "$env:USERPROFILE\Desktop\MFA-Analyzer".

  Note: The subdirectory 'MFA-Analyzer' is automatically created.

.PARAMETER Path
  Specifies the path to the CSV-based input file (*-AuthenticationMethods.csv).

  Note: The matching User Registration Details file (*-UserRegistrationDetails.csv) is located automatically. The script first looks for the file with the same timestamp prefix in the same folder. If it isn't there, it picks the file with the closest timestamp in the same folder or in a sibling folder.

.EXAMPLE
  PS> .\MFA-Analyzer.ps1

.EXAMPLE
  PS> .\MFA-Analyzer.ps1 -Path "$env:USERPROFILE\Desktop\*-AuthenticationMethods.csv"

.EXAMPLE
  PS> .\MFA-Analyzer.ps1 -Path "H:\Microsoft-Extractor-Suite\*-AuthenticationMethods.csv" -OutputDir "H:\Microsoft-Analyzer-Suite"

.OUTPUTS
  MFA-Analyzer\MFA.xlsx
    Worksheet "Authentication Methods"     - Registered authentication methods per user (*-AuthenticationMethods.csv)
    Worksheet "User Registration Details"  - Registration and capability details per user (*-UserRegistrationDetails.csv, no disabled accounts)

  MFA-Analyzer\Stats\MFA-Status.xlsx                   - MFA Status (Enabled / Disabled)
  MFA-Analyzer\Stats\AuthenticationMethod.xlsx         - Users per authentication method (Hardware OATH from UserRegistrationDetails)
  MFA-Analyzer\Stats\MethodsRegistered.xlsx            - Combinations of registered methods
  MFA-Analyzer\Stats\MethodsRegistered-PerMethod.xlsx  - Users per registered method

  MFA-Analyzer\Transcript.txt                          - Transcript of the PowerShell session

.NOTES
  Author - Martin Willing

.LINK
  https://lethal-forensics.com/
#>

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region CmdletBinding

[CmdletBinding()]
Param(
    [String]$Path,
    [String]$OutputDir
)

#endregion CmdletBinding

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region Declarations

# Declarations

# Script Root
if ($PSVersionTable.PSVersion.Major -gt 2)
{
    # PowerShell 3+
    $SCRIPT_DIR = $PSScriptRoot
}
else
{
    # PowerShell 2
    $SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Definition
}

# Output Directory
if (!($OutputDir))
{
    $script:OUTPUT_FOLDER = "$env:USERPROFILE\Desktop\MFA-Analyzer" # Default
}
else
{
    if ($OutputDir -cnotmatch '.+(?=\\)') 
    {
        Write-Host "[Error] You must provide a valid directory path." -ForegroundColor Red
        Exit
    }
    else
    {
        $script:OUTPUT_FOLDER = "$OutputDir\MFA-Analyzer" # Custom
    }
}

# Configuration File (JSON)
if(!(Test-Path "$PSScriptRoot\Config.json"))
{
    Write-Host "[Error] Config.json NOT found." -ForegroundColor Red
    Exit
}
else
{
    $Config = Get-Content "$PSScriptRoot\Config.json" | ConvertFrom-Json

    # BackgroundColor
    if ($Config.ImportExcel.BackgroundColor)
    {
        if ($Config.ImportExcel.BackgroundColor -cnotmatch '^(([0-1]?[0-9]?[0-9])|([2][0-4][0-9])|(25[0-5])),(([0-1]?[0-9]?[0-9])|([2][0-4][0-9])|(25[0-5])),(([0-1]?[0-9]?[0-9])|([2][0-4][0-9])|(25[0-5]))$') # <0-255>,<0-255>,<0-255>
        {
            Write-Host "[Error] You must provide a valid RGB Color Code." -ForegroundColor Red
            Return
        }
    }

    # Excel - Color Scheme
    $script:BackgroundColor = [System.Drawing.Color]$Config.ImportExcel.BackgroundColor
    $script:FontColor       = $Config.ImportExcel.FontColor
}

#endregion Declarations

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region Header

# Check if PowerShell module 'ImportExcel' is installed
if (!(Get-Module -ListAvailable -Name ImportExcel))
{
    Write-Host "[Error] Please install 'ImportExcel' PowerShell module." -ForegroundColor Red
    Write-Host "[Info]  Check out: https://github.com/evild3ad/Microsoft-Analyzer-Suite/wiki#setup"
    Exit
}

# Windows Title
$DefaultWindowsTitle = $Host.UI.RawUI.WindowTitle
$Host.UI.RawUI.WindowTitle = "MFA-Analyzer - Automated Analysis of Authentication Methods and User Registration Details for DFIR"

# Flush Output Directory
if (Test-Path "$OUTPUT_FOLDER")
{
    Get-ChildItem -Path "$OUTPUT_FOLDER" -Force -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force -Recurse
    New-Item "$OUTPUT_FOLDER" -ItemType Directory -Force | Out-Null
}
else 
{
    New-Item "$OUTPUT_FOLDER" -ItemType Directory -Force | Out-Null
}

# Import Functions
$FilePath = "$SCRIPT_DIR\Functions"
if (Test-Path "$FilePath")
{
    if (Test-Path "$FilePath\*.ps1") 
    {
        Get-ChildItem -Path "$FilePath" -Filter *.ps1 | ForEach-Object { . $_.FullName }
    }
}

# Select Log File
if(!($Path))
{
    Function Get-LogFile($InitialDirectory)
    { 
        [System.Reflection.Assembly]::LoadWithPartialName("System.Windows.Forms") | Out-Null
        $OpenFileDialog = New-Object System.Windows.Forms.OpenFileDialog
        $OpenFileDialog.InitialDirectory = $InitialDirectory
        $OpenFileDialog.Filter = "Authentication Methods (*csv)|*-AuthenticationMethods.csv|All Files (*.*)|*.*"
        $OpenFileDialog.ShowDialog()
        $OpenFileDialog.Filename
        $OpenFileDialog.ShowHelp = $true
        $OpenFileDialog.Multiselect = $false
    }

    $Result = Get-LogFile

    if($Result -eq "OK")
    {
        $script:AuthenticationMethods = $Result[1]
    }
    else
    {
        $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
        Exit
    }
}
else
{
    $script:AuthenticationMethods = $Path
}

# Create a record of your PowerShell session to a text file
Start-Transcript -Path "$OUTPUT_FOLDER\Transcript.txt"

# Get Start Time
$startTime = (Get-Date)

# Logo
$Logo = @"
██╗     ███████╗████████╗██╗  ██╗ █████╗ ██╗      ███████╗ ██████╗ ██████╗ ███████╗███╗   ██╗███████╗██╗ ██████╗███████╗
██║     ██╔════╝╚══██╔══╝██║  ██║██╔══██╗██║      ██╔════╝██╔═══██╗██╔══██╗██╔════╝████╗  ██║██╔════╝██║██╔════╝██╔════╝
██║     █████╗     ██║   ███████║███████║██║█████╗█████╗  ██║   ██║██████╔╝█████╗  ██╔██╗ ██║███████╗██║██║     ███████╗
██║     ██╔══╝     ██║   ██╔══██║██╔══██║██║╚════╝██╔══╝  ██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║╚════██║██║██║     ╚════██║
███████╗███████╗   ██║   ██║  ██║██║  ██║███████╗ ██║     ╚██████╔╝██║  ██║███████╗██║ ╚████║███████║██║╚██████╗███████║
╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═╝      ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚══════╝╚═╝ ╚═════╝╚══════╝
"@

Write-Output ""
Write-Output "$Logo"
Write-Output ""

# Header
Write-Output "MFA-Analyzer - Automated Analysis of Authentication Methods and User Registration Details for DFIR"
Write-Output "(c) 2026 Martin Willing at Lethal-Forensics (https://lethal-forensics.com/)"
Write-Output ""

# Analysis date (ISO 8601)
$AnalysisDate = [datetime]::Now.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
Write-Output "Analysis date: $AnalysisDate UTC"
Write-Output ""

#endregion Header

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region Analysis

# Input-Check
if (!(Test-Path "$AuthenticationMethods"))
{
    Write-Host "[Error] $AuthenticationMethods does not exist." -ForegroundColor Red
    Write-Host ""
    Stop-Transcript
    $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
    Exit
}

# Check File Extension
$Extension = [IO.Path]::GetExtension($AuthenticationMethods)
if (!($Extension -eq ".csv" ))
{
    Write-Host "[Error] No CSV File provided." -ForegroundColor Red
    Stop-Transcript
    $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
    Exit
}

# Check Input File (*-AuthenticationMethods.csv)
$Header = ((Get-Content -Path "$AuthenticationMethods" -TotalCount 1) -replace '"', '').TrimStart([char]0xFEFF)
$RequiredColumns = @("user", "MFAstatus", "password")
$MissingColumns = $RequiredColumns | Where-Object { ($Header -split ",") -notcontains $_ }
if ($MissingColumns)
{
    Write-Host "[Error] $AuthenticationMethods is not a valid *-AuthenticationMethods.csv (missing column(s): $($MissingColumns -join ', '))." -ForegroundColor Red
    if ($AuthenticationMethods -match "UserRegistrationDetails")
    {
        Write-Host "[Info]  Please provide the *-AuthenticationMethods.csv. The matching *-UserRegistrationDetails.csv is located automatically."
    }
    Write-Host ""
    Stop-Transcript
    $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
    Exit
}

# Find the matching UserRegistrationDetails file
# Microsoft-Extractor-Suite (Get-MFA) may write both files into the same folder or into separate timestamped folders, e.g.:
# ...\MFA\20261125-140330\20261125-140330-AuthenticationMethods.csv
# ...\MFA\20261125-142029\20261125-142029-UserRegistrationDetails.csv
$File = Get-Item "$AuthenticationMethods"
$UserRegistrationDetails = $null

# 1. Same folder, same timestamp prefix (yyyyMMdd-HHmmss)
if ($File.Name -match "^(\d{8}-\d{6})")
{
    $Candidate = Join-Path $File.DirectoryName ($Matches[1] + "-UserRegistrationDetails.csv")
    if (Test-Path "$Candidate") { $UserRegistrationDetails = $Candidate }
}

# 2. Same folder or sibling folders: file with the closest LastWriteTime to the AuthenticationMethods file
if (!($UserRegistrationDetails))
{
    $SearchPaths = @($File.DirectoryName)
    if ($File.Directory.Parent) { $SearchPaths += $File.Directory.Parent.FullName }
    $Candidates = foreach ($SearchPath in $SearchPaths) { Get-ChildItem -Path "$SearchPath" -Filter "*-UserRegistrationDetails.csv" -File -Recurse -Depth 1 -ErrorAction SilentlyContinue }
    $Match = $Candidates | Sort-Object FullName -Unique | Sort-Object { [Math]::Abs(($_.LastWriteTime - $File.LastWriteTime).TotalSeconds) } | Select-Object -First 1
    if ($Match) { $UserRegistrationDetails = $Match.FullName }
}

# Input-Check
if (!($UserRegistrationDetails) -or !(Test-Path "$UserRegistrationDetails"))
{
    Write-Host "[Error] No *-UserRegistrationDetails.csv found next to $AuthenticationMethods." -ForegroundColor Red
    Write-Host ""
    Stop-Transcript
    $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
    Exit
}

# Output Files
$MFA_XLSX = "$OUTPUT_FOLDER\MFA.xlsx" # Worksheets: Authentication Methods, User Registration Details
New-Item "$OUTPUT_FOLDER\Stats" -ItemType Directory -Force | Out-Null

# Stats (in memory --> XLSX only)
$Stats = [ordered]@{}

#############################################################################################################################################################################################

# Processing Authentication Methods
Write-Output "[Info]  Processing Authentication Methods ..."

# Input Size
$InputSize = Get-FileSize((Get-Item "$AuthenticationMethods").Length)
Write-Output "[Info]  Total Input Size: $InputSize"

# Count rows of CSV (w/ thousands separators)
$Count = 0
switch -File "$AuthenticationMethods" { default { ++$Count } }
$Rows = '{0:N0}' -f $Count
Write-Output "[Info]  Total Lines: $Rows"

# Authentication Methods
$AMData = Import-Csv -Path "$AuthenticationMethods" -Delimiter ","

# Input-Check (no records)
if (($AMData | Measure-Object).Count -eq 0)
{
    Write-Host "[Error] $AuthenticationMethods contains no records." -ForegroundColor Red
    Write-Host ""
    Stop-Transcript
    $Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"
    Exit
}

$AMResults = [Collections.Generic.List[PSObject]]::new()
ForEach($Record in $AMData)
{
    $Line = [PSCustomObject]@{
    "UserPrincipalName"                = $Record.user
    "MFA Status"                       = $Record.MFAstatus
    "Password"                         = $Record.password
    "Microsoft Authenticator"          = $Record.app
    "Phone"                            = $Record.phone
    "E-Mail"                           = $Record.email
    "FIDO2"                            = $Record.fido2
    "Software OATH"                    = $Record.softwareoath
    "Windows Hello for Business"       = $Record.hellobusiness
    "Temporary Access Pass"            = if($Record.temporaryAccessPass){$Record.temporaryAccessPass}elseif($Record.tempaccess){$Record.tempaccess}else{"-"} # temporaryAccessPass (older versions: tempaccess)
    "Certificate-Based Authentication" = $Record.certificateBasedAuthConfiguration
    "QR Code + PIN"                    = if($Record.qrcodepin){$Record.qrcodepin}else{"-"}
    }

    $AMResults.Add($Line)
}

# XLSX (MFA.xlsx - Worksheet: Authentication Methods)
if ($AMResults.Count -gt 0)
{
    $AMResults | Export-Excel -Path "$MFA_XLSX" -FreezeTopRow -BoldTopRow -AutoSize -AutoFilter -WorkSheetname "Authentication Methods" -CellStyleSB {
    param($WorkSheet)
    # BackgroundColor and FontColor for specific cells of TopRow
    Set-Format -Address $WorkSheet.Cells["A1:L1"] -BackgroundColor $BackgroundColor -FontColor $FontColor
    # HorizontalAlignment "Center" of columns B-L
    $WorkSheet.Cells["B:L"].Style.HorizontalAlignment="Center"
    }
}

#############################################################################################################################################################################################

# Counts (Authentication Methods)
$AMTotal          = ($AMData | Measure-Object).Count
$SFACount         = ($AMData | Where-Object { $_.MFAstatus -eq "Disabled" -and $_.password -eq "True" } | Measure-Object).Count
$MFACount         = ($AMData | Where-Object { $_.MFAstatus -eq "Enabled" } | Measure-Object).Count
$PasswordCount    = ($AMData | Where-Object { $_.password -eq "True" } | Measure-Object).Count
$AppCount         = ($AMData | Where-Object { $_.app -eq "True" } | Measure-Object).Count
$PhoneCount       = ($AMData | Where-Object { $_.phone -eq "True" } | Measure-Object).Count
$EmailCount       = ($AMData | Where-Object { $_.email -eq "True" } | Measure-Object).Count
$FIDO2Count       = ($AMData | Where-Object { $_.fido2 -eq "True" } | Measure-Object).Count
$SoftwareOathCount = ($AMData | Where-Object { $_.softwareoath -eq "True" } | Measure-Object).Count
$HelloCount       = ($AMData | Where-Object { $_.hellobusiness -eq "True" } | Measure-Object).Count
$TAPCount         = ($AMData | Where-Object { $_.temporaryAccessPass -eq "True" -or $_.tempaccess -eq "True" } | Measure-Object).Count
$CBACount         = ($AMData | Where-Object { $_.certificateBasedAuthConfiguration -eq "True" } | Measure-Object).Count
$QRCount          = ($AMData | Where-Object { $_.qrcodepin -eq "True" } | Measure-Object).Count

# Count Users (UPN)
$Users = '{0:N0}' -f $AMTotal
Write-Output "[Info]  $Users User(s) found"

# Single-Factor Authentication
Write-Output ("[Info]  {0:N0} User(s) have Single-Factor Authentication enabled ($Users)" -f $SFACount)

# Multi-Factor Authentication
Write-Output ("[Info]  {0:N0} User(s) have Multi-Factor Authentication enabled ($Users)" -f $MFACount)

# Password Authentication Method (First-Factor Authentication)
# https://learn.microsoft.com/en-us/graph/api/resources/passwordauthenticationmethod?view=graph-rest-1.0
Write-Output ("[Info]  {0:N0} User(s) sign in with a password (First-Factor Authentication)" -f $PasswordCount)

# Microsoft Authenticator Authentication Method
# https://learn.microsoft.com/en-us/graph/api/resources/microsoftauthenticatorauthenticationmethod?view=graph-rest-1.0
Write-Output ("[Info]  {0:N0} User(s) sign in with the Microsoft Authenticator app" -f $AppCount)

# Phone Authentication Method
# https://learn.microsoft.com/en-us/graph/api/resources/phoneauthenticationmethod?view=graph-rest-1.0
Write-Output ("[Info]  {0:N0} User(s) sign in with a phone call or a text message (SMS)" -f $PhoneCount)

# Email Authentication Method
# https://learn.microsoft.com/en-us/graph/api/resources/emailauthenticationmethod?view=graph-rest-1.0
Write-Output ("[Info]  {0:N0} User(s) sign in with an Email OTP" -f $EmailCount)

# FIDO2 Authentication Method
# https://learn.microsoft.com/en-us/graph/api/resources/fido2authenticationmethod?view=graph-rest-1.0
Write-Output ("[Info]  {0:N0} User(s) sign in with FIDO2 Security Keys" -f $FIDO2Count)

# Software OATH Authentication Method (Software Token)
# https://learn.microsoft.com/en-us/graph/api/resources/softwareoathauthenticationmethod?view=graph-rest-1.0
Write-Output ("[Info]  {0:N0} User(s) sign in with an OATH Time-Based One Time Password (TOTP)" -f $SoftwareOathCount)

# Windows Hello For Business Authentication Method (Passwordless)
# https://learn.microsoft.com/en-us/graph/api/resources/windowshelloforbusinessauthenticationmethod?view=graph-rest-1.0
Write-Output ("[Info]  {0:N0} User(s) sign in with a Windows Hello for Business Key" -f $HelloCount)

# Temporary Access Pass Authentication Method (Passwordless)
# https://learn.microsoft.com/en-us/graph/api/resources/temporaryaccesspassauthenticationmethod?view=graph-rest-1.0
Write-Output ("[Info]  {0:N0} User(s) sign in with a Temporary Access Pass (TAP)" -f $TAPCount)

# Certificate-based Authentication Method (Passwordless)
# https://learn.microsoft.com/en-us/graph/api/resources/certificateBasedAuthConfiguration?view=graph-rest-1.0
Write-Output ("[Info]  {0:N0} User(s) sign in with a X.509 Certificate (CBA)" -f $CBACount)

# QR Code + PIN Authentication Method (Frontline Workers)
# https://learn.microsoft.com/en-us/graph/api/resources/qrcodepinauthenticationmethod?view=graph-rest-beta
Write-Output ("[Info]  {0:N0} User(s) sign in with a QR Code + PIN" -f $QRCount)

#############################################################################################################################################################################################

# Processing User Registration Details
Write-Output "[Info]  Processing User Registration Details ..."

# Input Size
$InputSize = Get-FileSize((Get-Item "$UserRegistrationDetails").Length)
Write-Output "[Info]  Total Input Size: $InputSize"

# Count rows of CSV (w/ thousands separators)
$Count = 0
switch -File "$UserRegistrationDetails" { default { ++$Count } }
$Rows = '{0:N0}' -f $Count
Write-Output "[Info]  Total Lines: $Rows"

# User Registration Details
# https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-methods-activity
# https://learn.microsoft.com/en-us/graph/api/authenticationmethodsroot-list-userregistrationdetails?view=graph-rest-1.0
# https://learn.microsoft.com/en-us/graph/api/resources/userregistrationdetails?view=graph-rest-1.0
$URDData = Import-Csv -Path "$UserRegistrationDetails" -Delimiter "," -Encoding UTF8

# Timestamp Formats (LastUpdatedDateTime depends on the culture of the system running Microsoft-Extractor-Suite)
# de-DE: dd.MM.yyyy HH:mm:ss | en-US: M/d/yyyy h:mm:ss tt | en-GB: dd/MM/yyyy HH:mm:ss | ISO 8601
$TimestampFormats = [string[]]@("dd.MM.yyyy HH:mm:ss", "M/d/yyyy h:mm:ss tt", "dd/MM/yyyy HH:mm:ss", "yyyy-MM-dd HH:mm:ss", "yyyy-MM-ddTHH:mm:ss", "yyyy-MM-ddTHH:mm:ssZ", "yyyy-MM-ddTHH:mm:ss.FFFFFFFZ")

Function ConvertTo-UtcTimestamp($Value)
{
    # Note: Timestamps are already UTC --> no ToUniversalTime()
    $Parsed = [datetime]::MinValue
    if ([string]::IsNullOrWhiteSpace($Value)) { return "" }
    if ([datetime]::TryParseExact($Value.Trim(), $TimestampFormats, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$Parsed))
    {
        return $Parsed.ToString("yyyy-MM-dd HH:mm:ss")
    }
    return $Value # Unknown format --> keep original value
}

$URDResults = [Collections.Generic.List[PSObject]]::new()
ForEach($Record in $URDData)
{
    $Line = [PSCustomObject]@{
    "Id"                                            = $Record.Id # User object identifier in Microsoft Entra ID.
    "UserDisplayName"                               = $Record.UserDisplayName # User Display Name
    "UserPrincipalName"                             = $Record.UserPrincipalName # User Principal Name
    "IsAdmin"                                       = $Record.IsAdmin # Indicates whether the user has an admin role in the tenant. This value can be used to check the authentication methods that privileged accounts are registered for and capable of.
    "MFA Capable"                                   = $Record.IsMfaCapable # Indicates whether the user has registered a strong authentication method for multifactor authentication. The method must be allowed by the authentication methods policy.
    "MFA Registered"                                = $Record.IsMfaRegistered # Indicates whether the user has registered a strong authentication method for multifactor authentication.
    "Passwordless Capable"                          = $Record.IsPasswordlessCapable # Indicates whether the user has registered a passwordless strong authentication method (including FIDO2, Windows Hello for Business, and Microsoft Authenticator (Passwordless) that is allowed by the authentication methods policy.
    "SSPR Capable"                                  = $Record.IsSsprCapable # Indicates whether the user has registered the required number of authentication methods for self-service password reset and the user is allowed to perform self-service password reset by policy.
    "SSPR Enabled"                                  = $Record.IsSsprEnabled # Indicates whether the user is allowed to perform self-service password reset by policy. The user may not necessarily have registered the required number of authentication methods for self-service password reset.
    "IsSystemPreferredAuthenticationMethodEnabled"  = $Record.IsSystemPreferredAuthenticationMethodEnabled # Indicates whether system preferred authentication method is enabled. If enabled, the system dynamically determines the most secure authentication method among the methods registered by the user.
    "MethodsRegistered"                             = ($Record | Select-Object -ExpandProperty MethodsRegistered).Replace("`r","").Replace("`n",", ").TrimEnd(", ") # Authentication methods used during registration
    "SystemPreferredAuthenticationMethods"          = $Record.SystemPreferredAuthenticationMethods # Collection of authentication methods that the system determined to be the most secure authentication methods among the registered methods for second factor authentication.
    "UserPreferredMethodForSecondaryAuthentication" = $Record.UserPreferredMethodForSecondaryAuthentication # The method the user selected as the default second-factor for performing multi-factor authentication.
    "UserType"                                      = $Record.UserType | ForEach-Object { $_.Replace("member","Member") } | ForEach-Object { $_.Replace("guest","Guest") } # Identifies whether the user is a member or guest in the tenant.
    "LastUpdatedDateTime"                           = ConvertTo-UtcTimestamp $Record.LastUpdatedDateTime # The date and time (UTC) when the record was last updated.
    }

    $URDResults.Add($Line)
}

# XLSX (MFA.xlsx - Worksheet: User Registration Details)
if ($URDResults.Count -gt 0)
{
    $URDResults | Export-Excel -Path "$MFA_XLSX" -FreezePane 2,4 -BoldTopRow -AutoSize -AutoFilter -WorkSheetname "User Registration Details" -CellStyleSB {
    param($WorkSheet)
    # BackgroundColor and FontColor for specific cells of TopRow
    Set-Format -Address $WorkSheet.Cells["A1:O1"] -BackgroundColor $BackgroundColor -FontColor $FontColor
    # HorizontalAlignment "Center" of columns B-O
    $WorkSheet.Cells["B:O"].Style.HorizontalAlignment="Center"
    }
}

# File Size (XLSX)
if (Test-Path "$MFA_XLSX")
{
    $Size = Get-FileSize((Get-Item "$MFA_XLSX").Length)
    Write-Output "[Info]  File Size (XLSX): $Size"
}

#############################################################################################################################################################################################

# Counts (User Registration Details)
# Note: UserRegistrationDetails do not include disabled accounts --> different total than Authentication Methods
$URDTotal          = ($URDData | Measure-Object).Count
$MFACapable        = ($URDData | Where-Object { $_.IsMfaCapable -eq "True" } | Measure-Object).Count
$PasswordlessCapable = ($URDData | Where-Object { $_.IsPasswordlessCapable -eq "True" } | Measure-Object).Count
$SSPRCapable       = ($URDData | Where-Object { $_.IsSsprCapable -eq "True" } | Measure-Object).Count
$URDWithMethods    = @($URDData | Where-Object { $_.MethodsRegistered -ne '' })

# Hardware OATH (Hardware Token) is not part of *-AuthenticationMethods.csv --> UserRegistrationDetails (MethodsRegistered: hardwareOneTimePasscode)
# https://learn.microsoft.com/en-us/graph/api/resources/hardwareoathauthenticationmethod?view=graph-rest-beta
$HardwareOathCount = ($URDData | Where-Object { $_.MethodsRegistered -match "hardwareOneTimePasscode" } | Measure-Object).Count

# Users capable of Entra Multi-Factor Authentication
Write-Output ("[Info]  {0:N0} Users capable of Entra Multi-Factor Authentication ({1:N0})" -f $MFACapable, $URDTotal)

# Users capable of Passwordless Authentication
Write-Output ("[Info]  {0:N0} Users capable of Passwordless Authentication ({1:N0})" -f $PasswordlessCapable, $URDTotal)

# Users capable of Self-Service Password Reset (SSPR)
Write-Output ("[Info]  {0:N0} Users capable of Self-Service Password Reset ({1:N0})" -f $SSPRCapable, $URDTotal)

# Users with a registered Hardware OATH Token (MethodsRegistered: hardwareOneTimePasscode)
Write-Output ("[Info]  {0:N0} Users registered a Hardware OATH Token ({1:N0})" -f $HardwareOathCount, $URDTotal)

# Second-Factor Authentication Method
if ($URDWithMethods.Count -eq 0)
{
    Write-Host ("[Alert] 0 Users registered a Second-Factor Authentication Method ({0:N0})" -f $URDTotal) -ForegroundColor Red
}

#############################################################################################################################################################################################

# Stats

# MFA Status (Stats)
$Stats["MFA-Status"] = $AMData | Group-Object MFAstatus | Select-Object @{Name='MFA Status'; Expression={$_.Name}},Count,@{Name='PercentUse'; Expression={"{0:p2}" -f ($_.Count / $AMTotal)}} | Sort-Object Count -Descending

# Authentication Method (Stats)
# PercentUse relative to all users in Authentication Methods - Hardware OATH relative to all users in UserRegistrationDetails
$Stats["AuthenticationMethod"] = @(
    [PSCustomObject]@{ AuthenticationMethod = "Single-Factor Authentication";     Count = $SFACount;          PercentUse = "{0:p2}" -f ($SFACount / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "Microsoft Authenticator";          Count = $AppCount;          PercentUse = "{0:p2}" -f ($AppCount / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "Phone";                            Count = $PhoneCount;        PercentUse = "{0:p2}" -f ($PhoneCount / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "E-Mail";                           Count = $EmailCount;        PercentUse = "{0:p2}" -f ($EmailCount / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "FIDO2";                            Count = $FIDO2Count;        PercentUse = "{0:p2}" -f ($FIDO2Count / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "SoftwareOath";                     Count = $SoftwareOathCount; PercentUse = "{0:p2}" -f ($SoftwareOathCount / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "Windows Hello for Business";       Count = $HelloCount;        PercentUse = "{0:p2}" -f ($HelloCount / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "Temporary Access Pass";            Count = $TAPCount;          PercentUse = "{0:p2}" -f ($TAPCount / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "Certificate-Based Authentication"; Count = $CBACount;          PercentUse = "{0:p2}" -f ($CBACount / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "QR Code + PIN";                    Count = $QRCount;           PercentUse = "{0:p2}" -f ($QRCount / $AMTotal) }
    [PSCustomObject]@{ AuthenticationMethod = "Hardware OATH";                    Count = $HardwareOathCount; PercentUse = if ($URDTotal -gt 0) { "{0:p2}" -f ($HardwareOathCount / $URDTotal) } else { "-" } }
)

# MethodsRegistered (Stats) - Combinations of registered methods (PercentUse relative to all users with at least one registered method)
if ($URDWithMethods.Count -ge 1)
{
    $Stats["MethodsRegistered"] = $URDWithMethods | ForEach-Object { $_.MethodsRegistered.Replace("`r","").Replace("`n",", ").Trim().TrimEnd(",") } | Group-Object | Select-Object @{Name='MethodsRegistered'; Expression={$_.Name}},Count,@{Name='PercentUse'; Expression={"{0:p2}" -f ($_.Count / $URDWithMethods.Count)}} | Sort-Object @{Expression='Count'; Descending=$true},@{Expression='MethodsRegistered'; Descending=$false}
}

# MethodsRegistered per Method (Stats) - One row per authentication method (PercentUse relative to all users in UserRegistrationDetails)
$PerMethod = foreach ($User in $URDWithMethods)
{
    $User.MethodsRegistered -split '[,\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' } | Sort-Object -Unique
}

if (($PerMethod | Measure-Object).Count -ge 1 -and $URDTotal -gt 0)
{
    $Stats["MethodsRegistered-PerMethod"] = $PerMethod | Group-Object | Select-Object @{Name='Method'; Expression={$_.Name}},@{Name='Users'; Expression={$_.Count}},@{Name='PercentUse'; Expression={"{0:p2}" -f ($_.Count / $URDTotal)}} | Sort-Object @{Expression='Users'; Descending=$true},@{Expression='Method'; Descending=$false}
}

# XLSX (Stats)
$WorksheetNames = @{
    "MFA-Status"                  = "MFA-Status"
    "AuthenticationMethod"        = "Authentication Method"
    "MethodsRegistered"           = "Methods Registered"
    "MethodsRegistered-PerMethod" = "Methods Registered (Method)"
}

foreach ($Name in $Stats.Keys)
{
    if (($Stats[$Name] | Measure-Object).Count -ge 1)
    {
        # MFA-Status: columns A-C centered, all other stats: columns B-C centered
        $script:CenterColumns = if ($Name -eq "MFA-Status") { "A:C" } else { "B:C" }
        $Stats[$Name] | Export-Excel -Path "$OUTPUT_FOLDER\Stats\$Name.xlsx" -FreezeTopRow -BoldTopRow -AutoSize -AutoFilter -WorkSheetname $WorksheetNames[$Name] -CellStyleSB {
        param($WorkSheet)
        # BackgroundColor and FontColor for specific cells of TopRow
        Set-Format -Address $WorkSheet.Cells["A1:C1"] -BackgroundColor $BackgroundColor -FontColor $FontColor
        # HorizontalAlignment "Center"
        $WorkSheet.Cells[$CenterColumns].Style.HorizontalAlignment="Center"
        }
    }
}

#endregion Analysis

#############################################################################################################################################################################################
#############################################################################################################################################################################################

#region Footer

# Get End Time
$endTime = (Get-Date)

# Echo Time elapsed
Write-Output ""
Write-Output "FINISHED!"

$Time = ($endTime-$startTime)
$ElapsedTime = ('Overall analysis duration: {0} h {1} min {2} sec' -f $Time.Hours, $Time.Minutes, $Time.Seconds)
Write-Output "$ElapsedTime"

# Stop logging
Write-Host ""
Stop-Transcript
Start-Sleep 1

# Reset Windows Title
$Host.UI.RawUI.WindowTitle = "$DefaultWindowsTitle"

#endregion Footer

#############################################################################################################################################################################################
#############################################################################################################################################################################################

# SIG # Begin signature block
# MIInkAYJKoZIhvcNAQcCoIIngTCCJ30CAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCdcP67h3Ge9SAt
# +3sNEg8IQtC2y0WA0MWC5ILyOUT7NqCCIKQwggYaMIIEAqADAgECAhBiHW0MUgGe
# O5B5FSCJIRwKMA0GCSqGSIb3DQEBDAUAMFYxCzAJBgNVBAYTAkdCMRgwFgYDVQQK
# Ew9TZWN0aWdvIExpbWl0ZWQxLTArBgNVBAMTJFNlY3RpZ28gUHVibGljIENvZGUg
# U2lnbmluZyBSb290IFI0NjAeFw0yMTAzMjIwMDAwMDBaFw0zNjAzMjEyMzU5NTla
# MFQxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxKzApBgNV
# BAMTIlNlY3RpZ28gUHVibGljIENvZGUgU2lnbmluZyBDQSBSMzYwggGiMA0GCSqG
# SIb3DQEBAQUAA4IBjwAwggGKAoIBgQCbK51T+jU/jmAGQ2rAz/V/9shTUxjIztNs
# fvxYB5UXeWUzCxEeAEZGbEN4QMgCsJLZUKhWThj/yPqy0iSZhXkZ6Pg2A2NVDgFi
# gOMYzB2OKhdqfWGVoYW3haT29PSTahYkwmMv0b/83nbeECbiMXhSOtbam+/36F09
# fy1tsB8je/RV0mIk8XL/tfCK6cPuYHE215wzrK0h1SWHTxPbPuYkRdkP05ZwmRmT
# nAO5/arnY83jeNzhP06ShdnRqtZlV59+8yv+KIhE5ILMqgOZYAENHNX9SJDm+qxp
# 4VqpB3MV/h53yl41aHU5pledi9lCBbH9JeIkNFICiVHNkRmq4TpxtwfvjsUedyz8
# rNyfQJy/aOs5b4s+ac7IH60B+Ja7TVM+EKv1WuTGwcLmoU3FpOFMbmPj8pz44MPZ
# 1f9+YEQIQty/NQd/2yGgW+ufflcZ/ZE9o1M7a5Jnqf2i2/uMSWymR8r2oQBMdlyh
# 2n5HirY4jKnFH/9gRvd+QOfdRrJZb1sCAwEAAaOCAWQwggFgMB8GA1UdIwQYMBaA
# FDLrkpr/NZZILyhAQnAgNpFcF4XmMB0GA1UdDgQWBBQPKssghyi47G9IritUpimq
# F6TNDDAOBgNVHQ8BAf8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADATBgNVHSUE
# DDAKBggrBgEFBQcDAzAbBgNVHSAEFDASMAYGBFUdIAAwCAYGZ4EMAQQBMEsGA1Ud
# HwREMEIwQKA+oDyGOmh0dHA6Ly9jcmwuc2VjdGlnby5jb20vU2VjdGlnb1B1Ymxp
# Y0NvZGVTaWduaW5nUm9vdFI0Ni5jcmwwewYIKwYBBQUHAQEEbzBtMEYGCCsGAQUF
# BzAChjpodHRwOi8vY3J0LnNlY3RpZ28uY29tL1NlY3RpZ29QdWJsaWNDb2RlU2ln
# bmluZ1Jvb3RSNDYucDdjMCMGCCsGAQUFBzABhhdodHRwOi8vb2NzcC5zZWN0aWdv
# LmNvbTANBgkqhkiG9w0BAQwFAAOCAgEABv+C4XdjNm57oRUgmxP/BP6YdURhw1aV
# cdGRP4Wh60BAscjW4HL9hcpkOTz5jUug2oeunbYAowbFC2AKK+cMcXIBD0ZdOaWT
# syNyBBsMLHqafvIhrCymlaS98+QpoBCyKppP0OcxYEdU0hpsaqBBIZOtBajjcw5+
# w/KeFvPYfLF/ldYpmlG+vd0xqlqd099iChnyIMvY5HexjO2AmtsbpVn0OhNcWbWD
# RF/3sBp6fWXhz7DcML4iTAWS+MVXeNLj1lJziVKEoroGs9Mlizg0bUMbOalOhOfC
# ipnx8CaLZeVme5yELg09Jlo8BMe80jO37PU8ejfkP9/uPak7VLwELKxAMcJszkye
# iaerlphwoKx1uHRzNyE6bxuSKcutisqmKL5OTunAvtONEoteSiabkPVSZ2z76mKn
# zAfZxCl/3dq3dUNw4rg3sTCggkHSRqTqlLMS7gjrhTqBmzu1L90Y1KWN/Y5JKdGv
# spbOrTfOXyXvmPL6E52z1NZJ6ctuMFBQZH3pwWvqURR8AgQdULUvrxjUYbHHj95E
# jza63zdrEcxWLDX6xWls/GDnVNueKjWUH3fTv1Y8Wdho698YADR7TNx8X8z2Bev6
# SivBBOHY+uqiirZtg0y9ShQoPzmCcn63Syatatvx157YK9hlcPmVoa1oDE5/L9Uo
# 2bC5a4CH2RwwggZrMIIE06ADAgECAhEAjEGek78rzqyIBig7dhm9PDANBgkqhkiG
# 9w0BAQwFADBUMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVk
# MSswKQYDVQQDEyJTZWN0aWdvIFB1YmxpYyBDb2RlIFNpZ25pbmcgQ0EgUjM2MB4X
# DTI0MTExNDAwMDAwMFoXDTI3MTExNDIzNTk1OVowVzELMAkGA1UEBhMCREUxFjAU
# BgNVBAgMDU5pZWRlcnNhY2hzZW4xFzAVBgNVBAoMDk1hcnRpbiBXaWxsaW5nMRcw
# FQYDVQQDDA5NYXJ0aW4gV2lsbGluZzCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCC
# AgoCggIBANGfbuacjMHp2wkUsx7FBA1F3xoy/vcNOVrrwbpDy75XZNjUlD9niPag
# Ij0BNbcrc/s0A92UTRCa12MLQX/viOx+KX+LwvDG7JPTfjBptWJkpRyh2YqwQWEz
# 1qbxbmRSAu4LkUgrjA06rlN/Nh0dPIm7V5HZe5IOgynTCDjmY64U0FtgHwNUG0fG
# hu9arh4KzeVTFfTvBHdCvZS1v3bDx5Ta8qvZKz3EiH9i8zhTGAGk7Ujo75ba0AHm
# abKciCgJ9fua7qIPcD4CGlD0a/bT0bzfLwU+sUkhZTvtNN6ESts+NnTvjFfCuUSS
# GcZQKTXD4qI21kdpKfRf6+eGonui0HFBlAARKWFZekMoK6eedWdWDC9Va1xwCHFk
# 73l6J/pWyz9SEJoFnbqzOWd4a0V5MKUjj6Teap9a6h21eMdzyiEByVantdXLCWLC
# EIUSwBwWSmQLKK97LSyoR+vCIydHLV6UfVLftdxBpq/n5u3grG0he45UTHe8z0wd
# 2WtpbTLWifkTyLi1qB0jjlMfQtTTzS5tzYwqqrple2mVO7XB0XYKDLeF9JIuQmxx
# FYCm+m847pW1ziNMb8A7qKo3kzpLB36DjRe2zEEP+BKT2QyqSAnWkPUanmCQec/W
# 96635iAn3FZxEMkju9yKz2qxfC1XJt44KHnqtNC8L9N/oEm2KJ4RAgMBAAGjggGz
# MIIBrzAfBgNVHSMEGDAWgBQPKssghyi47G9IritUpimqF6TNDDAdBgNVHQ4EFgQU
# jHJkCYQeXu4B8TBsHifMjwwIItswDgYDVR0PAQH/BAQDAgeAMAwGA1UdEwEB/wQC
# MAAwEwYDVR0lBAwwCgYIKwYBBQUHAwMwSgYDVR0gBEMwQTA1BgwrBgEEAbIxAQIB
# AwIwJTAjBggrBgEFBQcCARYXaHR0cHM6Ly9zZWN0aWdvLmNvbS9DUFMwCAYGZ4EM
# AQQBMEkGA1UdHwRCMEAwPqA8oDqGOGh0dHA6Ly9jcmwuc2VjdGlnby5jb20vU2Vj
# dGlnb1B1YmxpY0NvZGVTaWduaW5nQ0FSMzYuY3JsMHkGCCsGAQUFBwEBBG0wazBE
# BggrBgEFBQcwAoY4aHR0cDovL2NydC5zZWN0aWdvLmNvbS9TZWN0aWdvUHVibGlj
# Q29kZVNpZ25pbmdDQVIzNi5jcnQwIwYIKwYBBQUHMAGGF2h0dHA6Ly9vY3NwLnNl
# Y3RpZ28uY29tMCgGA1UdEQQhMB+BHW13aWxsaW5nQGxldGhhbC1mb3JlbnNpY3Mu
# Y29tMA0GCSqGSIb3DQEBDAUAA4IBgQBnR0EwzCW5YZv4wPWsZZo+1pes1meVmo5n
# GBt2swsEoBCvRAZwgsJUhnhJlhp69PnIxHqMUZICOBoW2eTxmlu0bCKD9538L8PU
# 17xJnJ9920Auez/kIfEydTySzu63t2xHrMUPj9uaWO6hSiLnlbr9dT/Wmv62pFpk
# Ym+NIolAI30yEUC9dKk8+pGyPbvN7X4pggEXX8vQFbQdLR31mEZJSgTCowMulB/Z
# 6okXLLLNa3bVVWEsXqaBnV0Tm0ItljsRHPHr+Hk3sXTDfrWiKCLMxsIx1JPb1c5z
# mYHyroLJ7s6YR8zaMHJFZr5x3hHJyw3anbAdG6SmrjyJf609UqYfA0p/66m4o8NA
# B5XgnuBQK168iw62jKILb5qaKa7zWjjbgOX42wDIIvPRJe80CFW+1TvcfrWC2g9r
# 9Jai56bZL5vOnuga8Y+in/2aHgJeSLotV4MfeEMzyFmwmD8ROghaIOjNNzbJarBX
# g7PJ3jHkjHyVyRcyBa7JZzGYsrVGYqkwggaCMIIEaqADAgECAhA2wrC9fBs656Oz
# 3TbLyXVoMA0GCSqGSIb3DQEBDAUAMIGIMQswCQYDVQQGEwJVUzETMBEGA1UECBMK
# TmV3IEplcnNleTEUMBIGA1UEBxMLSmVyc2V5IENpdHkxHjAcBgNVBAoTFVRoZSBV
# U0VSVFJVU1QgTmV0d29yazEuMCwGA1UEAxMlVVNFUlRydXN0IFJTQSBDZXJ0aWZp
# Y2F0aW9uIEF1dGhvcml0eTAeFw0yMTAzMjIwMDAwMDBaFw0zODAxMTgyMzU5NTla
# MFcxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxLjAsBgNV
# BAMTJVNlY3RpZ28gUHVibGljIFRpbWUgU3RhbXBpbmcgUm9vdCBSNDYwggIiMA0G
# CSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCIndi5RWedHd3ouSaBmlRUwHxJBZvM
# WhUP2ZQQRLRBQIF3FJmp1OR2LMgIU14g0JIlL6VXWKmdbmKGRDILRxEtZdQnOh2q
# mcxGzjqemIk8et8sE6J+N+Gl1cnZocew8eCAawKLu4TRrCoqCAT8uRjDeypoGJrr
# uH/drCio28aqIVEn45NZiZQI7YYBex48eL78lQ0BrHeSmqy1uXe9xN04aG0pKG9k
# i+PC6VEfzutu6Q3IcZZfm00r9YAEp/4aeiLhyaKxLuhKKaAdQjRaf/h6U13jQEV1
# JnUTCm511n5avv4N+jSVwd+Wb8UMOs4netapq5Q/yGyiQOgjsP/JRUj0MAT9Yrcm
# XcLgsrAimfWY3MzKm1HCxcquinTqbs1Q0d2VMMQyi9cAgMYC9jKc+3mW62/yVl4j
# nDcw6ULJsBkOkrcPLUwqj7poS0T2+2JMzPP+jZ1h90/QpZnBkhdtixMiWDVgh60K
# mLmzXiqJc6lGwqoUqpq/1HVHm+Pc2B6+wCy/GwCcjw5rmzajLbmqGygEgaj/OLoa
# nEWP6Y52Hflef3XLvYnhEY4kSirMQhtberRvaI+5YsD3XVxHGBjlIli5u+NrLedI
# xsE88WzKXqZjj9Zi5ybJL2WjeXuOTbswB7XjkZbErg7ebeAQUQiS/uRGZ58NHs57
# ZPUfECcgJC+v2wIDAQABo4IBFjCCARIwHwYDVR0jBBgwFoAUU3m/WqorSs9UgOHY
# m8Cd8rIDZsswHQYDVR0OBBYEFPZ3at0//QET/xahbIICL9AKPRQlMA4GA1UdDwEB
# /wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MBMGA1UdJQQMMAoGCCsGAQUFBwMIMBEG
# A1UdIAQKMAgwBgYEVR0gADBQBgNVHR8ESTBHMEWgQ6BBhj9odHRwOi8vY3JsLnVz
# ZXJ0cnVzdC5jb20vVVNFUlRydXN0UlNBQ2VydGlmaWNhdGlvbkF1dGhvcml0eS5j
# cmwwNQYIKwYBBQUHAQEEKTAnMCUGCCsGAQUFBzABhhlodHRwOi8vb2NzcC51c2Vy
# dHJ1c3QuY29tMA0GCSqGSIb3DQEBDAUAA4ICAQAOvmVB7WhEuOWhxdQRh+S3OyWM
# 637ayBeR7djxQ8SihTnLf2sABFoB0DFR6JfWS0snf6WDG2gtCGflwVvcYXZJJlFf
# ym1Doi+4PfDP8s0cqlDmdfyGOwMtGGzJ4iImyaz3IBae91g50QyrVbrUoT0mUGQH
# bRcF57olpfHhQEStz5i6hJvVLFV/ueQ21SM99zG4W2tB1ExGL98idX8ChsTwbD/z
# IExAopoe3l6JrzJtPxj8V9rocAnLP2C8Q5wXVVZcbw4x4ztXLsGzqZIiRh5i111T
# W7HV1AtsQa6vXy633vCAbAOIaKcLAo/IU7sClyZUk62XD0VUnHD+YvVNvIGezjM6
# CRpcWed/ODiptK+evDKPU2K6synimYBaNH49v9Ih24+eYXNtI38byt5kIvh+8aW8
# 8WThRpv8lUJKaPn37+YHYafob9Rg7LyTrSYpyZoBmwRWSE4W6iPjB7wJjJpH2930
# 8ZkpKKdpkiS9WNsf/eeUtvRrtIEiSJHN899L1P4l6zKVsdrUu1FX1T/ubSrsxrYJ
# D+3f3aKg6yxdbugot06YwGXXiy5UUGZvOu3lXlxA+fC13dQ5OlL2gIb5lmF6Ii8+
# CQOYDwXM+yd9dbmocQsHjcRPsccUd5E9FiswEqORvz8g3s+jR3SFCgXhN4wz7NgA
# nOgpCdUo4uDyllU9PzCCBqcwggSPoAMCAQICEQCQrAhyIP3Fp8RrXMcN9z0GMA0G
# CSqGSIb3DQEBDAUAMFcxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExp
# bWl0ZWQxLjAsBgNVBAMTJVNlY3RpZ28gUHVibGljIFRpbWUgU3RhbXBpbmcgUm9v
# dCBSNDYwHhcNMjYwMzI1MDAwMDAwWhcNNDEwMzI0MjM1OTU5WjBVMQswCQYDVQQG
# EwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMSwwKgYDVQQDEyNTZWN0aWdv
# IFB1YmxpYyBUaW1lIFN0YW1waW5nIENBIFI0MTCCAiIwDQYJKoZIhvcNAQEBBQAD
# ggIPADCCAgoCggIBAK7kSqIBrYIcYvlmLVuaA8zw1RfBhkn4G1CoemzjcYtML6yN
# UvKmwGH7y6/5MuSC1UYP/+9KYDSqvMQt/1hEKHYxMAD9oZpBkoaDQFEKbOJHelsK
# e+BaO0ZcENTKfePcraVkA7wrGAW2XHA5gQCQv4IKori/3PNOXxnDMOk8yIMgVrlM
# eTxqfWJ4XkjT1xc2s9DD7URHWWJOFobTPoWs6mrDFlaY9FlAHDYTfbzvxQHVsvRm
# n3W+5ZmCwyk02I8KgGPT/UX4sTz41GiR+ppwUjQXa1+2tEHZbsdAKUtH3OPEVtZv
# lt7atx4h83IdRR8oYi8wjY3OjFKXFecWpQbzzsPxbUKPwMWiTrzwkrFa8dH/1pDK
# RJt371W62PfqKPayCr/XbnBOlRn8CALSmHnRtGzuAWtTJpcT3BKw6oy8IIL6wSbu
# 938F6ZIbRNIc1dKbIJtr4ULN6R5ZfTdNEhwXctqp3RHDbg4fuOl6LjNoaFwjud92
# EEDhzxFJzE1jqN4csceZIwxOT1aqfsfh0uFQE/lgTBuBs3i6/WL2W1OceWLy3XEd
# XRK1f0EWCuea6dNfX2RRdjUfk5EltFnJkN2+bWhnK14OPRKcyjOv5hKZ0iV4NRNd
# 1+hjtva1rPyzb5Bs7EvFxqEQhgZbOq7qH3nm0rBwA0dxniBOYCFPdu246JCxAgMB
# AAGjggFuMIIBajAfBgNVHSMEGDAWgBT2d2rdP/0BE/8WoWyCAi/QCj0UJTAdBgNV
# HQ4EFgQUOnSlDGfGQlDC/bX8x7spNIL0erkwDgYDVR0PAQH/BAQDAgGGMBIGA1Ud
# EwEB/wQIMAYBAf8CAQAwEwYDVR0lBAwwCgYIKwYBBQUHAwgwIwYDVR0gBBwwGjAI
# BgZngQwBBAIwDgYMKwYBBAGyMQECAQMIMEwGA1UdHwRFMEMwQaA/oD2GO2h0dHA6
# Ly9jcmwuc2VjdGlnby5jb20vU2VjdGlnb1B1YmxpY1RpbWVTdGFtcGluZ1Jvb3RS
# NDYuY3JsMHwGCCsGAQUFBwEBBHAwbjBHBggrBgEFBQcwAoY7aHR0cDovL2NydC5z
# ZWN0aWdvLmNvbS9TZWN0aWdvUHVibGljVGltZVN0YW1waW5nUm9vdFI0Ni5wN2Mw
# IwYIKwYBBQUHMAGGF2h0dHA6Ly9vY3NwLnNlY3RpZ28uY29tMA0GCSqGSIb3DQEB
# DAUAA4ICAQAy3lJHZvGeA2b43yhzoarvobHVzbfl+RfuPDwej0wCQkYAN6scTt2G
# wFe22qbOCv/tllqFlLKQZE+E9jVyuPTbyQHwrM7R0oLapAEDC1+CowsqSRf/ptir
# a5Pfd4PoHICnb9coPQtyZmHSQp5y9IGvqWf1qNfq7V2fHZ8DvEQrLUzeoGF9BJRY
# u2OzacW3QQtUum3NOVf0gPRwv6I4991uhncJ6VP4lcpUpHZKB7R3hiIUC09mR9Kj
# zPVnXHvL9n2bAwiUECfK5Zezhiw27F2tgi39DETfU8M4n0N6xLgFzsf05M5GURX8
# C9+IX9V6kpmmKtrUzMti4LD66gtmf+mSm934K81NL6YQeMEk1rpYrWPypcW76Mir
# 6wb1AgseLIHqn/GkeuQm7zOTDf3f5WoX14qVNjZWNHF3JxkutV6ZnhinfCLfdv5b
# nwKWUfceqOajCVntI6uCbHxjBg6SCsexc5AfIGno7gVFvwifT4XONPsSUaJ71XsJ
# +EvciVUVnjOO4qxm0fWJTd8a7jP8mc4ZPqwJvQFtOp7+6G+kUJAF0fnE8YgD8utt
# BReNTa1YmAeFMiqc38e8fI4eLm0zjM/eeGCHasnoqqrbGwcF41iz9HXzFDwN4iD5
# z3QShp6HRiU3UpTwDJiiXcr0z6pjl7PyzJ3/tmWtGehV7CAfc/WlyzCCBuIwggTK
# oAMCAQICEQDnTvJVsFBP+tum3/f8i6MVMA0GCSqGSIb3DQEBDAUAMFUxCzAJBgNV
# BAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxLDAqBgNVBAMTI1NlY3Rp
# Z28gUHVibGljIFRpbWUgU3RhbXBpbmcgQ0EgUjQxMB4XDTI2MDMyNTAwMDAwMFoX
# DTM3MDYyNDIzNTk1OVowcjELMAkGA1UEBhMCR0IxFzAVBgNVBAgTDkdyZWF0ZXIg
# TG9uZG9uMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxMDAuBgNVBAMTJ1NlY3Rp
# Z28gUHVibGljIFRpbWUgU3RhbXBpbmcgU2lnbmVyIFIzNzCCAiIwDQYJKoZIhvcN
# AQEBBQADggIPADCCAgoCggIBALL/w21L3FDZRS0FEXfZuPtUrefibnRSqOT/NNyJ
# LOJhXjQfUspqHT+gSSVgbjYThUI/cO+wFQHoOakKQNnSMKdkE8gR69ofXlkk5DAV
# Y/ZlevliOUmlvrw2Vuz4SU28rHfb/Vgd17eqpRIvJuO6XE8vPpPzn4c4iorszUF6
# nwuynKEQ/+rqfDmQbFNKsa+5+Z4f4kXwKdUFxUwUDjQWUhiHRwMlUWGF9N91aAvL
# +9a4sxCgqR/ez8W8HJ/XqvSu1vIeb+J6bDFKKgkv3PJkMMpQ0BsdeXR2FejZXFRX
# Y1w9dZe6gqyMv7px+TpWbYMefECUV0WxoEMgXUk6RKcLo94uUHOdmfZu4Xe8ghgl
# yro3/N4VEKTj8dcPPvOBGxFEx1QH6uHKTkWhloGPDScurcZnd8KUtTHl6zmlQDHM
# 04MwGfsmQViKnYEAYE8RHl5XRE6GTq0ZMb59SIyJX6+CODVic/kW+dhbIS1Z5AP8
# HaGne/PRG+12QzSneKDJp3Ot+k4GrmmlWT9iy6FNCQ/32K+d4cAZ+Ll7uWbEn6Z6
# gE+tEu7MyZvzWvPNsRKMkcyyflFW1zpRyzutwypALXc9Qg7sFsYERNXa58KZXqU9
# Onc/tck6+adQJFM9tW8xOnE//P5I4eDj84IGGKqzgUD37ihC+WST3DfY0YBKWL0Z
# aubnAgMBAAGjggGOMIIBijAfBgNVHSMEGDAWgBQ6dKUMZ8ZCUML9tfzHuyk0gvR6
# uTAdBgNVHQ4EFgQUYRDpehKvUcSF1PLPpHQPUM0gr/gwDgYDVR0PAQH/BAQDAgbA
# MAwGA1UdEwEB/wQCMAAwFgYDVR0lAQH/BAwwCgYIKwYBBQUHAwgwSgYDVR0gBEMw
# QTAIBgZngQwBBAIwNQYMKwYBBAGyMQECAQMIMCUwIwYIKwYBBQUHAgEWF2h0dHBz
# Oi8vc2VjdGlnby5jb20vQ1BTMEoGA1UdHwRDMEEwP6A9oDuGOWh0dHA6Ly9jcmwu
# c2VjdGlnby5jb20vU2VjdGlnb1B1YmxpY1RpbWVTdGFtcGluZ0NBUjQxLmNybDB6
# BggrBgEFBQcBAQRuMGwwRQYIKwYBBQUHMAKGOWh0dHA6Ly9jcnQuc2VjdGlnby5j
# b20vU2VjdGlnb1B1YmxpY1RpbWVTdGFtcGluZ0NBUjQxLmNydDAjBggrBgEFBQcw
# AYYXaHR0cDovL29jc3Auc2VjdGlnby5jb20wDQYJKoZIhvcNAQEMBQADggIBAAPq
# PY3RrM36GXqTpsoHn9TpW5I6z3dkFvc9zPL1W0Egq7j3jtnkbAvRoWeAjGX4ZK4s
# WsmA+u4EJG8okQmybuS/4tDUI5UIQb21n4hG2vihxShrneWB0VoQ2VLQ3jCCRmRt
# AQ+/7H7WVKNiH5Pgl4v2ZTOdPsStzpKnl1YuRrmww/+bcZmLqgk909ywIpZqAfub
# YfbEMYjIckLk90f2mG+L8qaGSS2JJVM02pV5XltZ1fbOFETpRN/PQhwygIv33qUU
# jJ1fE4ITgw0McMzRqziWdOJP8ocxxw7qXxz1OdRWCalyL1qvUgAFnZTVdSRiMYZK
# f0wLcQcM/1Xf1W4FW9nff8ERX8RZJGt/TtPuMWmUpf6BCv9Q6o8YyUTtknvZRpSQ
# 0nLttWXdtwsrN2mMgfMuR//gxVrVXvDzCoK/lbiA6dEZOW53lQwBFtEzwE/FH8Jd
# hegyYg4PymZOTZrGBEvgsbxe25yEhJ0IdGa1pwCYsarldJhJVMdNcAOU7jyIMqHc
# czav3wtIXp/SwbXZ3xX0mfsLfANSJ47G4qPgx1atb6GIlTaQXzu/p4fTQeAIUVzZ
# XT4K984IyfuO7NLjWMtog1wGUpZD98pv+4Mt9Y5bvfPUjaUVjtePy1DVdi0rl5ES
# NYi0zyOmXVxtA5zzxu1H7RdLZOZugT/XjX69rY9bMYIGQjCCBj4CAQEwaTBUMQsw
# CQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMSswKQYDVQQDEyJT
# ZWN0aWdvIFB1YmxpYyBDb2RlIFNpZ25pbmcgQ0EgUjM2AhEAjEGek78rzqyIBig7
# dhm9PDANBglghkgBZQMEAgEFAKCBhDAYBgorBgEEAYI3AgEMMQowCKACgAChAoAA
# MBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisGAQQBgjcCAQsxDjAMBgor
# BgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAmn3dyCLniXJa2OnsgZpzS4JDk126E
# EuNaFRwmBLyhKjANBgkqhkiG9w0BAQEFAASCAgAuM0GsN6Gw+ZdtvxpTOe4PRcUK
# vZSsdCL2GVDeRLVU1k5BRFwKa6SOPYxYv4LzWxaxo7hFX8Jr04r48W/ZCYTc+naK
# lzNbu1hgUyMlIvGO7tQXukz6W6QqOFsiEBj2hmyZXmGvy8EzByVvR4aezSpCMm4L
# iOYepk7vEPyQFN1j4Nx9Wx+qoQX+OVnhehVeYi+plrVKYs7CVkhswN2DZ1wYREwk
# LGdfs8FAmxU53gZ4DIGzg1namigADTbOyla/CGEnDknZuLhJ5qEKrYPxQHB3QISg
# XRq9S9aG91uCkjkHfZQ+CiXXagDO2joJpxGLNLQ5Zb/1oB/ELIHN/SN/Aa67qAu7
# Dwv8Dsn6Bj4rqr2zreSkttIzUWLa47cGVemO3Fltgti3+xqF1V8svrvN+wctHd+5
# yf94jnMYmaqgXvEfNwfxCDh9cPTWllfkzpiT445eq61le5ynRS3qhcvhG4TPrC1E
# A/WynFjJj5tP2Jt35T/C5bBTHy2F6DBXhoR22swiGSLbJaSIWpxQPI4ZR3ouW9v8
# s+mCof2mCcYnWGUbLUDPgcxgWZf7b8vVwVolS7YlT6Zfzv7yMtEBsjWfRwcBJijx
# rnU4fHwyG0F5RLxyo8yg4tRYEq+5ECrDYJI+Ce4OxRHdfICTT2bk8nwgJWmqJCYO
# 1yk27kR9GEpM4hYxV6GCAyMwggMfBgkqhkiG9w0BCQYxggMQMIIDDAIBATBqMFUx
# CzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxLDAqBgNVBAMT
# I1NlY3RpZ28gUHVibGljIFRpbWUgU3RhbXBpbmcgQ0EgUjQxAhEA507yVbBQT/rb
# pt/3/IujFTANBglghkgBZQMEAgIFAKB5MBgGCSqGSIb3DQEJAzELBgkqhkiG9w0B
# BwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTEzMDA2MjQ1N1owPwYJKoZIhvcNAQkEMTIE
# MNLuDY1qw2Si8GRepqxS4QvuiWulvHDsOMszcs7CWiUnelrMorTH/CNerwE+F9PR
# 0zANBgkqhkiG9w0BAQEFAASCAgCRo1wxMZh1YhqkIlgT98Ovkt+wiXHzxChFu0tO
# xi8IXlpdugCZAvfpIRDIQXOSf99yiaBY2B1C8/XRqZCHsBN9aBpgfRsgCZGgdROJ
# 3eJKLTmnfvANQ9HlMMHUnb9bBPlsr5pAmEn+ifELiOkbByFrP7sOTeBpzG1ZKUwg
# 38xHwYYNypnRHGM8te7lEwKLjEt1l5zvuQAfS4Q4MLZbb8RT/J12Z+3SMAvCySAW
# WK12RL1LjYXbw1eHGw2h7+2aMCgIoxFSMm1TTcsA3U388Gbcj/hAQY79aBhRH67E
# 2jiACO1FOLbMr5YuWJf+P/v2F9l+b5G/vb4qX8Fb8xikoq75K/Jwp3YHXmmvJd0O
# wWXctUrUrkKmVeBuZ0anSjRHFjz2kDfnW0YT88uy3glqAWPwr+ytCll5qcbE+pfN
# +cVIrtfVpfumIyuXTAd3pfJdPSk0ujG9HiBPxh7btWCG7/mc4Wx7c8p5iITbhJQr
# MmkZDkOGXQeY0LFyCYHj7/rc6qW04nUAOseXcGUqftyqamWkkbu1O6C49XyuuQUx
# Bib/EsnKNQDGS12J7vRGK1xS1Et6ARrR8zUpSx3o2KrIOEb4Avfb/3aG9zKw0nCz
# OMHCT0ZyTySgGUqV9500z/w3PeoAn2q5hCG30ulpSnccanypAsVpPeURxaLOM+k4
# CxpjFw==
# SIG # End signature block
