# Scanning permissions

`sfsec` only sends read requests. The permissions below are what Salesforce
requires before it will return each dataset. Holding one of them does not let
this tool create, update, or delete org data.

## Minimum

**API Enabled** lets the scanning user call the API. **View Setup and
Configuration** covers most setup objects and metadata. With those two, a scan
finishes even when other datasets are unavailable. Rules that needed the
missing data are `NOT_EVALUATED`, the score ignores them, and coverage shows
how much of the catalogue ran.

## Full coverage

These are the extra permissions behind the datasets that the minimum pair
cannot read. The table is generated from the collectors. It is the list the
tool checks.

- **Modify All Data** — Health Check score and Health Check risks. Salesforce
  requires it to read those objects. `sfsec` still cannot send a write.
- **Manage MFA in API** — the MFA dataset asks for **Manage Multi-Factor
  Authentication in API**.
- **View All Users** — the user list.
- **Author Apex** — Apex class and trigger bodies.
- **View All Data** — content distributions and public documents. Visualforce,
  Aura, and LWC bodies are collected under **Customize Application**.
- **Manage Users** — login history and user-login rows.
- **View Event Log Files**, **Transaction Security**, and **Manage Encryption
  Keys** — those three datasets.

A profile or permission set with the minimum pair plus the rows above can
evaluate the catalogue, subject to licences and features the org does not
have. A missing feature becomes `unavailable` rather than a finding.

## Datasets

Generated from the dataset declarations. Do not edit the table by hand.
A test compares this file with the registry.

| Dataset | Source | Permission |
| --- | --- | --- |
| apex_classes | tooling | Author Apex |
| apex_code_coverage | tooling | View Setup and Configuration |
| apex_org_wide_coverage | tooling | View Setup and Configuration |
| apex_test_results | tooling | View Setup and Configuration |
| apex_triggers | tooling | Author Apex |
| async_apex_jobs | rest | View Setup and Configuration |
| aura_sources | tooling | Customize Application |
| auth_providers | rest | View Setup and Configuration |
| certificates | tooling | View Setup and Configuration |
| connected_apps | rest | View Setup and Configuration |
| connected_apps_metadata | metadata | View Setup and Configuration |
| content_distributions | rest | View All Data |
| cors_origins | metadata | View Setup and Configuration |
| cron_triggers | rest | View Setup and Configuration |
| csp_trusted_sites | tooling | View Setup and Configuration |
| data_skew | rest | View All Data |
| domains | rest | View Setup and Configuration |
| duplicate_rules | rest | View Setup and Configuration |
| encryption_secrets | rest | Manage Encryption Keys |
| event_log_files | rest | View Event Log Files |
| external_client_apps | metadata | View Setup and Configuration |
| field_definitions | rest | View Setup and Configuration |
| field_permissions_guest | rest | View Setup and Configuration |
| flow_metadata | metadata | View Setup and Configuration |
| flows | tooling | View Setup and Configuration |
| health_check | tooling | Modify All Data |
| health_check_risks | tooling | Modify All Data |
| installed_packages | tooling | View Setup and Configuration |
| login_history | rest | Manage Users |
| lwc_sources | tooling | Customize Application |
| mfa_methods | rest | Manage Multi-Factor Authentication in API |
| named_credentials | rest | View Setup and Configuration |
| networks | rest | View Setup and Configuration |
| oauth_tokens | rest | View Setup and Configuration |
| object_permissions | rest | View Setup and Configuration |
| org_limits | rest | View Setup and Configuration |
| organization | rest | View Setup and Configuration |
| permission_set_assignments | rest | View Setup and Configuration |
| permission_set_group_components | rest | View Setup and Configuration |
| permission_sets | rest | View Setup and Configuration |
| profiles_metadata | metadata | View Setup and Configuration |
| public_documents | rest | View All Data |
| remote_sites | tooling | View Setup and Configuration |
| saml_sso | metadata | View Setup and Configuration |
| scanning_user | rest | API Enabled |
| security_settings | metadata | View Setup and Configuration |
| setup_audit_trail | rest | View Setup and Configuration |
| setup_entity_access | rest | View Setup and Configuration |
| sharing_models | tooling | View Setup and Configuration |
| sharing_rules | metadata | View Setup and Configuration |
| sites | rest | View Setup and Configuration |
| trace_flags | tooling | View Setup and Configuration |
| transaction_security_policies | rest | Transaction Security |
| user_logins | rest | Manage Users |
| user_roles | rest | View Setup and Configuration |
| users | rest | View All Users |
| validation_rules | tooling | View Setup and Configuration |
| visualforce_components | tooling | Customize Application |
| visualforce_pages | tooling | Customize Application |
| workflow_rules | metadata | View Setup and Configuration |
