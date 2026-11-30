# Changelog  

All changes to the Microsoft-Analyzer-Suite will be documented in this file.  

## [1.9.1] - 2026-11-30
### Added
- MFA-Analyzer: User Registration Details (*-UserRegistrationDetails.csv is located automatically)
- MFA-Analyzer: MFA.xlsx (Worksheets: Authentication Methods, User Registration Details)
- MFA-Analyzer: QR Code + PIN
- MFA-Analyzer: Hardware OATH Token (MethodsRegistered: hardwareOneTimePasscode)
- MFA-Analyzer: MethodsRegistered (Stats)
- MFA-Analyzer: MethodsRegistered-PerMethod (Stats)
- RiskyDetections-Analyzer: Support for *-RiskyEvents.csv (Microsoft-Extractor-Suite)
- RiskyDetections-Analyzer: RiskEventType Color Coding (29 Risk Event Types)
- RiskyDetections-Analyzer: RiskState and MITRE ATT&CK Alerts
- Application-Blacklist: ConnectWise Cloud Management (7 Apps), rclone
- UserAgent-Blacklist: DeviceRegistrationClient, Dsreg/, Microsoft.OData.Client/, Python-urllib/

### Changed
- MFA-Analyzer: XLSX output only
- RiskyDetections-Analyzer: XLSX output only

### Fixed
- RiskyDetections-Analyzer: Timestamps (UTC) independent of the regional settings
- RiskyDetections-Analyzer: IPinfo Enrichment for records w/o IP address
- RiskyDetections-Analyzer: ASN-Blacklist Conditional Formatting (exact match)
- MFA-Analyzer: Temporary Access Pass
- ASN-Blacklist: AS2856, AS8100 removed / AS210558 added
- Country-Blacklist: Indonesia
- Config.json: IPinfo AccessToken (Placeholder)
- Minor fixes and improvements

## [1.9.0] - 2026-07-06
### Added
- OAuthPermissions-Analyzer: OAuthSentry Feed (OAuth Application Intelligence)
- OAuthPermissions-Analyzer: AppRegistrations.csv
- OAuthPermissions-Analyzer: ServicePrincipals.csv
- OAuthPermissions-Analyzer: Microsoft Entra Connect Sync (ConnectSyncProvisioning_)
- UALGraph-Analyzer: Microsoft Teams Support (15 DuckDB Queries)

### Fixed
- Minor fixes and improvements

## [1.8.0] - 2026-06-01
### Added
- UALGraph-Analyzer

### Fixed
- Minor fixes and improvements

## [1.7.1] - 2026-05-01
### Added
- UAL-Analyzer: Mailbox Synchronization for Offline Usage / Data Exfiltration via Sync Access
- UAL-Analyzer: SharePoint Synchronization for Offline Usage / Data Exfiltration via FileSyncDownloadedFull
- UAL-Analyzer: AtpDetection
- UAL-Analyzer: SearchQueryInitiatedExchange
- UAL-Analyzer: SearchQueryInitiatedSharePoint
- UAL-Analyzer: UserAuthenticationMethod (Bitfield Mapping)

### Fixed
- Minor fixes and improvements

## [1.7.0] - 2025-10-21
### Added
- ServicePrincipal-Analyzer
- Config.json: ImportExcel - Custom Color Scheme

### Fixed
- Minor fixes and improvements

## [1.6.1] - 2025-09-18
### Added
- Admins-Analyzer

### Fixed
- Minor fixes and improvements

## [1.6.0] - 2025-07-24
### Added
- EntraSignInLogs-Analyzer: UniqueTokenIdentifier
- EntraSignInLogs-Analyzer: IncomingTokenType
- EntraSignInLogs-Analyzer: SignInTokenProtectionStatus
- EntraSignInLogs-Analyzer: SignInTokenProtectionStatus (Stats)
- EntraSignInLogs-Analyzer: Suspicious Sign-Ins via Visual Studio Code
- EntraSignInLogs-Analyzer: Suspicious ADRS Token Request(s) by Microsoft Authentication Broker
- EntraAuditLogs-Analyzer: Suspicious Cloud Device Registration
- UAL-Analyzer: ActorInfoString
- UAL-Analyzer: ActorInfoString (Stats)
- Config.ps1 &#8594; Config.json

### Fixed
- Minor fixes and improvements

## [1.5.1] - 2025-06-03
### Added
- RiskyDetections-Analyzer: ASN-Blacklist.csv
- RiskyDetections-Analyzer: Country-Blacklist.csv
- RiskyDetections-Analyzer: UserAgent-Blacklist.csv
- RiskyDetections-Analyzer: Check for Microsoft Entra ID Premium P2 license
- RiskyDetections-Analyzer: IP Enrichment w/ IPinfo

## Fixed
- EntraSignInLogs-Analyzer: CreatedDateTime
- EntraAuditLogs-Analyzer: ActivityDateTime

## [1.5.0] - 2025-05-15
### Added
- EntraSignInLogs-Analyzer: OriginalTransferMethod
- EntraSignInLogs-Analyzer: OriginalTransferMethod (Stats)
- EntraSignInLogs-Analyzer: UserAgent-Blacklist.csv
- EntraSignInLogs-Analyzer: CrossTenantAccessType
- EntraSignInLogs-Analyzer: Hunting for Suspicious Sign-In Activity (20 Rules)
- MTL-Analyzer: Detection of Inbound and Outbound Messages sent by eM Client
- UAL-Analyzer: Detection of Inbound and Outbound Messages sent by eM Client
- UAL-Analyzer: UpdateInboxRules + Create
- UAL-Analyzer: UpdateInboxRules + Update
- UAL-Analyzer: UpdateInboxRules + Delete
- UAL-Analyzer: 'Update' Mailbox-Auditing Actions View

### Fixed
- Minor fixes and improvements

## [1.4.0] - 2025-02-24
### Added
- UAL-Analyzer: Detection of suspicious Inbox Rules via RegEx (incl. Conditional Formatting)
- UAL-Analyzer: MoveToFolder-Blacklist.csv
- UAL-Analyzer: UniqueTokenId and IssuedAtTime added to Hunt View &#8594; correlate with SignInLogs
- UAL-Analyzer: RecordType / Id (Stats)
- UAL-Analyzer: Line Charts - SharePoint (Workload), OneDrive (Workload), and FileDownloaded (SharePoint and OneDrive)
- OAuthPermissions-Analyzer: Microsoft Graph Edition
- OAuthPermissions-Analyzer: Detection of suspicious OAuth Apps (Anomalous ReplyUrls, Common Naming Patterns)

### Fixed
- Minor fixes and improvements

## [1.3.0] - 2025-01-27
### Added
- UAL-Analyzer: UserAgent-Blacklist.csv
- UAL-Analyzer: MailItemsAccessed &#8594; AppId-AppDisplayName (Stats)
- UAL-Analyzer: ClientInfoString and Mailbox Synchronization detection of eM Client (Traitorware)
- EntraAuditLogs-Analyzer: UserAgent-Blacklist.csv
- EntraAuditLogs-Analyzer: Activity (Line Chart)
- EntraSignInLogs-Analyzer: UserAgent-Blacklist.csv
- EntraSignInLogs-Analyzer: SignInEventTypes (Stats)

### Fixed
- ReadTheDocs links of the Microsoft-Extractor-Suite documentation updated
- Multiple minor fixes and improvements

## [1.2.0] - 2025-01-20
### Added
- ADAuditLogsGraph-Analyzer &#8594; EntraAuditLogs-Analyzer
- ADSignInLogsGraph-Analyzer &#8594; EntraSignInLogs-Analyzer
- EntraSignInLogs-Analyzer: Intune Bypass / Device Compliance Bypass
- MailboxAuditStatus-Analyzer
- MailboxPermissions-Analyzer
- Devices-Analyzer
- Helper-Script: Updater v0.3
- SECURITY.md

## [1.1.0] - 2024-12-18
### Added
- Performance Improvement: Inefficient addition operator for arrays &#8594; Generic lists
- ASN-Blacklist updated
- Helper-Script: Get-AssignedRoles.ps1

## [1.0.1] - 2024-11-21
### Fixed
- MFA-Analyzer: Input Filename Change (User Registration Details). Reported by @DoubtfulTurnip

## [1.0.0] - 2024-11-20
### Added
- UAL-Analyzer: UserLoginFailed.xlsx
- UAL-Analyzer: Device Code Authentication failed (CmsiInterrupt)
- IPinfo.io Subscription Check added to all PowerShell scripts
- All PowerShell scripts are now digitally signed with a valid code signing certificate

## Changed
- CHANGELOG.md
