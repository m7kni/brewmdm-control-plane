---
kind: reference
reader: contributor
---

# Apple configuration coverage

Each row is one kind of Apple configuration or management object. A supported row has a
placeholder fixture under `internal/mdm/schema/testdata/parity`, and
`internal/mdm/schema/parity_fixtures_test.go` reads the first and last columns.

| Row | Apple type | Disposition |
| --- | --- | --- |
| SC-01 | `com.apple.TCC.configuration-profile-policy`, `com.apple.configuration.app.settings` | supported |
| SC-02 | `com.apple.associated-domains` | supported |
| SC-03 | `com.apple.MCX.FileVault2`, `com.apple.MCX`, `com.apple.security.FDERecoveryKeyEscrow` | supported |
| SC-04 | `com.apple.security.firewall` | supported |
| SC-05 | `com.apple.systempolicy.control` | supported |
| SC-06 | `com.apple.servicemanagement` | supported |
| SC-07 | `com.apple.notificationsettings` | supported |
| SC-08 | `com.apple.extensiblesso`, `com.apple.configuration.extensible-sso` | supported |
| SC-09 | `com.apple.system-extension-policy` | supported |
| SC-10 | `com.apple.applicationaccess`, `com.apple.configuration.intelligence.settings` | supported |
| SC-11 | `com.apple.app.lock` | supported |
| SC-12 | `com.apple.configuration.passcode.settings` | supported |
| SC-13 | `com.apple.configuration.safari.settings` | supported |
| SC-14 | `com.apple.configuration.softwareupdate.settings` | supported |
| SC-15 | `com.apple.configuration.external-intelligence.settings` | supported |
| SC-16 | `com.apple.configuration.softwareupdate.enforcement.specific` | gap |
| SC-17 | none | gap |
| SC-18 | none | supported |
| SC-19 | none | supported |
| SC-20 | none | excluded |
| SC-21 | none | gap |
| SC-22 | none | gap |
| P-01 | `com.apple.TCC.configuration-profile-policy` | supported |
| P-02 | `com.apple.servicemanagement` | supported |
| P-03 | `com.apple.notificationsettings` | supported |
| P-04 | `com.apple.system-extension-policy` | supported |
| P-05 | `com.apple.webcontent-filter`, `com.apple.configuration.webcontent-filter.plugin` | supported |
| P-06 | `com.apple.screensaver` | supported |
| P-07 | `com.apple.MCX` | supported |
| P-08 | `com.apple.vpn.managed` | supported |
| P-09 | `com.apple.wifi.managed` | supported |
| P-10 | `com.apple.google-oauth` | supported |
| P-11 | `com.apple.wifi.managed` | gap |
| P-12 | `com.apple.ManagedClient.preferences` | gap |
| P-13 | none | gap |
| P-14 | none | gap |
| T-01 | `com.apple.ManagedClient.preferences` | gap |
| T-02 | `com.apple.security.scep`, `com.apple.asset.credential.scep` | gap |
| T-03 | `com.apple.security.scep`, `com.apple.asset.credential.scep` | gap |
| T-04 | `com.apple.security.root`, `com.apple.configuration.security.certificate` | supported |
| T-05 | `com.apple.airprint`, `com.apple.extensiblesso`, `com.apple.homescreenlayout` | supported |
| T-06 | `com.apple.eas.account`, `com.apple.configuration.account.exchange` | supported |
| T-07 | `com.apple.mobiledevice.passwordpolicy`, `com.apple.applicationaccess`, `com.apple.configuration.app.settings` | supported |
| C-01 | none | gap |
| C-02 | none | gap |
| C-03 | none | gap |
| AC-01 | none | gap |
| AC-02 | none | gap |
| E-01 | none | excluded |
| S-01 | none | gap |
| CA-01 | none | gap |
| F-01 | none | supported |
| TS-01 | none | gap |
| A-01 | none | gap |
| A-02 | none | gap |
| A-03 | none | supported |
| A-04 | none | supported |
| A-05 | none | supported |
| A-06 | none | gap |
