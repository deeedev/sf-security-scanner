# sfsec security report

| | |
| --- | --- |
| Org | Example Org |
| Edition | Developer Edition \(sandbox\) |
| Score | 49 \(F\) |
| Coverage | 50% |
| Platform Health | 72 \(C\) |
| Platform Health coverage | 80% |
| Generated | 2026-11-28T12:00:00Z |
| Collected | 2026-11-28T10:00:00Z |
| API version | 62.0 |
| Scanning user | ada@⁠example.test |
| Profile | System \| Administrator |
| Tool | sfsec 0.1.0 |

## Summary

| Severity | Findings |
| --- | --- |
| critical | 1 |
| high | 1 |
| medium | 1 |
| low | 1 |
| info | 1 |

Rules: FAIL 6, PASS 0, NOT_EVALUATED 1, ERROR 1. Suppressed findings: 1.

## Critical

### PRIV-001 — Too many \| admins

**Severity:** critical  
**Module:** security  
**Status:** FAIL  
**Fingerprint:** `1111111111111111`

first line second line

**Risk.** A stolen admin session can change the whole org.

**Remediation.** Setup \> Users \> Permission Sets. Remove Modify All Data.

**Affected**

- User `005USER00000001` ada — Modify All Data
- User `005USER00000002` bea

**References**

- https://help.salesforce.com/s/articleView?id=sf.users_profiles_about.htm&type=5

## High

### CODE-001 — Apex sharing keywords on entry points

**Severity:** high  
**Module:** security  
**Status:** FAIL  
**Fingerprint:** `2222222222222222`

Leak: without sharing class exposes an entry point

**Risk.** Callers inherit the class sharing mode.

**Remediation.** Setup \> Custom Code \> Apex Classes. Declare the class with sharing.

**Affected**

- ApexClass `01pLEAK00000001` Leak — line 1

**References**

- https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_keywords_sharing.htm

## Medium

### NET-003 — Remote site allows cleartext

**Severity:** medium  
**Module:** security  
**Status:** FAIL  
**Fingerprint:** `3333333333333333`

Unsafe calls http://plain.example.test

**Risk.** Traffic can be read on the network.

**Remediation.** Setup \> Security \> Remote Site Settings. Use https.

**Affected**

- RemoteSite `0rpUNSAFE000001` Unsafe — http://plain.example.test
- RemoteSite `0rpHTTP00000001`

## Low

### PWD-009 — Password hint is weak

**Severity:** low  
**Module:** security  
**Status:** FAIL  
**Fingerprint:** `4444444444444444`

The history length is short.

## Info

### ZZZ-001 — Inventory of connected apps

**Severity:** info  
**Module:** security  
**Status:** FAIL  
**Fingerprint:** `5555555555555555`

One connected app is installed.

**Risk.** None beyond visibility.

**Remediation.** Review Setup \> Apps \> Connected Apps.

**Affected**

- ConnectedApp `0H4000000000001` Loose App

**References**

- Salesforce Security Guide
- https://help.salesforce.com/s/articleView?id=sf.connected_app_overview.htm&type=5

## Suppressed

- `USER-001` 6666666666666666 — Inactive user still enabled (break-glass admin, reviewed quarterly)

## Not evaluated

- `HC-001`: dataset missing from snapshot

## Errors

- `CODE-099`: ValueError: boom

## Warnings

- coverage 50% is below 70% still partial

## Diff

New: 1. Resolved: 1. Unchanged: 2.

### New

- `1111111111111111` **critical** PRIV-001 — Too many \| admins

### Resolved

- `0000000000000000` **medium** SESS-001 — Session timeout was long
