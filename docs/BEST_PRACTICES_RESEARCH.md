# Platform best-practices research

Phase 8 research for the `practices` module. Every URL below was opened with the
session web fetch or web search tool (the search tool returned the page body).
Curl against `help.salesforce.com` returned the client-rendered shell
("Sorry to interrupt / CSS Error") and the limits cheatsheet returned HTTP 403,
so those two were not used as sources. Thresholds Salesforce does not state are
marked as our default and the reason is in the same row.

Today's date for "already past end of support" is 29 November 2026.

## Sources opened

| # | Page | What it fixed |
| --- | --- | --- |
| 1 | https://architect.salesforce.com/docs/architect/well-architected/guide/overview | Trusted, Easy, Adaptable are the legacy three capabilities. Trusted protects stakeholders. Easy delivers value fast. Adaptable evolves with the business. |
| 2 | https://architect.salesforce.com/docs/architect/well-architected/guide/trusted-overview | Trusted = Secure, Compliant, Reliable. Reliable includes scalability and data volume. |
| 3 | https://architect.salesforce.com/docs/architect/well-architected/guide/easy-overview.html | Easy = Intentional (maintainability, readability, documentation), Automated (efficiency, data integrity, error handling), Engaging. |
| 4 | https://architect.salesforce.com/docs/architect/well-architected/guide/reliable | "no parent should have more than 10,000 child records" and "no single user or queue owns … more than 10,000 records from the same object." |
| 5 | https://architect.salesforce.com/docs/architect/well-architected/guide/tea-pillar-mapping.html | Legacy sub-pillars now sit under Trust, Reliability, Operational Excellence, Resource and Cost Optimization, and Fairness. Automated and Intentional map primarily to Operational Excellence. |
| 6 | https://architect.salesforce.com/docs/architect/well-architected-tools/guide/patterns | Adaptable patterns: Resilient (lifecycle, incident response) and Composable (separation of concerns). |
| 7 | https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_triggers_bestpract.htm | Bulk triggers. Flawed pattern is `Trigger.new[0]` and SOQL inside `for (Mileage__c m : Trigger.new)`. Correct pattern is one query with `IN :ids`. "Minimize the number of DML operations by adding records to collections." |
| 8 | https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_limits_tips.htm | "one transaction can issue up to 100 SOQL queries and up to 150 DML statements." SOQL inside a `for` loop "isn’t a good practice". DML on one sObject inside a loop hits the 150 DML limit. A SOQL for-loop (`for (List<Merchandise__c> ml : [SELECT …])`) is the recommended batching pattern, not a violation. |
| 9 | https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_gov_limits.htm | Synchronous SOQL 100, async SOQL 200, DML statements 150. Future methods: 50 per invocation (0 in batch and future contexts). Class and trigger character limit 1,000,000. Org Apex 6 MB (scratch orgs 10 MB). Method size 65,535 bytecode instructions. Test classes do not count toward the 6 MB org limit. |
| 10 | https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_async_overview.htm | "Salesforce recommends that you use Queueable Apex instead of Apex future methods." Queueables add job ids, non-primitive types, and chaining. |
| 11 | https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_testing_best_practices.htm | Deploy gate: "Unit tests must cover at least 75% of your Apex code, and all of those tests must complete successfully." "Every trigger must have some test coverage." "Always handle all exceptions that are caught, instead of merely catching the exceptions." "Use the methods of the Assert class." `System.debug` is not coverage. |
| 12 | https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_testing_seealldata_using.htm | "The best practice, however, is to run Apex tests with data silo using `@isTest(SeeAllData=false)`." `SeeAllData=true` on a class applies to methods that do not set the keyword. A method annotation cannot turn a class-level `true` off. |
| 13 | https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_triggers_order_of_execution.htm | Save order: before-save record-triggered flows, before triggers, validation rules, duplicate rules, after triggers, workflow rules, then Process Builder and flows "not in a guaranteed order." "To control the order of execution of Salesforce Flow automations, use record-triggered flows." |
| 14 | https://help.salesforce.com/s/articleView?id=001096524&language=en_US&type=1 | "Salesforce no longer supports Workflow Rules and Process Builder as of December 31, 2025." They still run. No support and no bug fixes. Migrate with the Migrate to Flow tool. Setup path: Process Automation → Workflow Rules, and Process Automation → Process Builder. |
| 15 | https://help.salesforce.com/s/articleView?id=sf.workflow_rules_new.htm&language=en_US&type=5 | Same date on the create-a-workflow page. After that date you can still activate and edit rules. "For new automations, create flows in Flow Builder." |
| 16 | https://help.salesforce.com/s/articleView?id=sf.migrate_to_flow.htm&language=en_US | "use the Migrate to Flow tool" and test in a sandbox first. Points at "Define the Run Order of Record-Triggered Flows for an Object." |
| 17 | https://help.salesforce.com/s/articleView?id=flow_considerations.htm&language=en_US&type=5 | Flow transactions use Apex governor limits. A limit failure rolls the transaction back "even if the element has a defined fault connector path." |
| 18 | https://help.salesforce.com/s/articleView?id=flow_concepts_type&language=en_US | Before-save record-triggered flows support only Assignment, Decision, Get Records, and Loop, and can change only the triggering record. |
| 19 | https://developer.salesforce.com/docs/atlas.en-us.api_meta.meta/api_meta/meta_visual_workflow.htm | Flow metadata. `processType` `Workflow` is "a record change process" (Process Builder). `InvocableProcess` is an invocable process. `triggerOrder` is 1 to 2,000 (API 54.0+). `start.triggerType` includes `RecordBeforeSave`, `RecordAfterSave`, `RecordBeforeDelete`. `start.object` is the triggering object. `loops.nextValueConnector` walks the iteration path; `noMoreValuesConnector` leaves the loop. `faultConnector` is documented on record create, update, delete, lookup, and action calls. It is not a field on `FlowSubflow` in this page. `status` `Obsolete` and `Draft` display as Inactive. Flows created before API 50.0 can show API version 0 until resaved. |
| 20 | https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/tooling_api_objects_flow.htm | Tooling `Flow.ProcessType` includes `Workflow` ("record change process") and `InvocableProcess`. |
| 21 | https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/api_rest_eol.htm | As of the page text: 41.0 through 67.0 supported. 31.0 through 40.0 supported, deprecated Summer '27, retired Summer '28. 21.0 through 30.0 retired and unavailable as of Summer '25. 7.0 through 20.0 retired Summer '22. |
| 22 | https://help.salesforce.com/s/articleView?id=000389618&language=en_US&type=1 | API versions 21.0–30.0 retired Summer '25. "This retirement does not impact the API versions of Apex Classes, Apex Triggers, Visualforce Pages, Flows, and Process Builders." |
| 23 | https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/tooling_api_eol.htm | Same retirement table for the Tooling API, with 41.0 through 66.0 listed supported on that page. |
| 24 | https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_limits.htm | `GET /services/data/vXX.X/limits`. Needs View Setup and Configuration. Each block is Max and Remaining. `DataStorageMB` and `FileStorageMB` also need Manage Users. Watched names: `DailyApiRequests`, `DailyAsyncApexExecutions`, `DailyBulkApiBatches` (else `DailyBulkApiRequests`), `SingleEmail`, `MassEmail`, `HourlyPublishedPlatformEvents`, `DailyDeliveredPlatformEvents`. |
| 25 | https://help.salesforce.com/s/articleView?id=000382172&language=en_US&type=1 | Default Apex character limit 6,000,000 since Summer '18. "Monitor utilization proactively, especially as you approach the character limit (80%–85% utilization)." Setup: Apex Classes → Percent of Apex Used. A limit increase also requires 75% coverage. |
| 26 | https://help.salesforce.com/s/articleView?id=005223994&language=en_US&type=1 | Custom fields per object: Personal 5, Contact Manager 25, Group 100, Essentials 100, Professional 100, Enterprise 500, Unlimited 800, Performance 800, Developer 500. Hard cap 900 on most standard objects. Support cannot raise it. |
| 27 | https://help.salesforce.com/s/articleView?id=xcloud.overview_limits_enterprise.htm&language=en_US&type=5 | Enterprise: 500 custom fields per object, 200 custom objects. "an org can’t have more than 3,000 custom objects." The same page's example gives Unlimited 2,000 custom objects created in the org. |
| 28 | https://developer.salesforce.com/docs/atlas.en-us.draes.meta/draes/draes_group_membership_data_skew.htm | "Ownership data skew is when a single user owns more than 10,000 records of an object." |
| 29 | https://developer.salesforce.com/docs/atlas.en-us.draes.meta/draes/draes_object_relationships_parent_child_data_skew.htm | "a large number of child records (10,000 or more) with a single parent account." |
| 30 | https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/tooling_api_objects_apexorgwidecoverage.htm | `ApexOrgWideCoverage.PercentCovered` (int). View Setup. Tooling API 29.0+. |
| 31 | https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/tooling_api_objects_apexcodecoverageaggregate.htm | `ApexClassOrTriggerId`, `NumLinesCovered`, `NumLinesUncovered`. The relationship `ApexClassOrTrigger` is polymorphic, so the name is not selected. View Setup. |
| 32 | https://developer.salesforce.com/docs/atlas.en-us.object_reference.meta/object_reference/sforce_api_objects_asyncapexjob.htm | `JobType` includes `BatchApex`, `Queueable`, `Future`, `ScheduledApex`, `TestRequest`, `TestWorker`. `Status` includes `Failed` and `Aborted`. `NumberOfErrors` is batch failures. `CreatedDate` is not in the field list on this page; the collector uses it only when describe has it, else `CompletedDate`. |
| 33 | https://help.salesforce.com/s/articleView?id=sf.perm_sets_best_practices.htm&language=en_US&type=5 | "When possible, assign users the Minimum Access - Salesforce profile … Then, use permission sets and permission set groups." "you can avoid creating dozens or even hundreds of profiles." |
| 34 | https://help.salesforce.com/s/articleView?id=platform.admin_userprofiles.htm&language=en_US&type=5 | Profiles repeat that same Minimum Access guidance. |
| 35 | https://help.salesforce.com/s/articleView?id=sf.duplicate_rules_overview.htm&language=en_US&type=5 | "You can use up to five active duplicate rules per object." The page does not require Account, Contact, or Lead to have one. |
| 36 | https://developer.salesforce.com/docs/atlas.en-us.object_reference.meta/object_reference/sforce_api_objects_domain.htm | `Domain` is a custom web address for a site, not the org My Domain. "DomainSite contains records for domains that serve your Experience Cloud sites only when enhanced domains are deployed. The system-managed site hostnames … end in `.my.site.com`." Needs View Setup or Manage Custom Domains. |
| 37 | https://developer.salesforce.com/docs/platform/salesforce-code-analyzer/guide/engine-pmd.html | PMD is a cross-check, not a dependency. "bundled rules detect common flaws in code, such as empty catch blocks." |
| 38 | https://developer.salesforce.com/blogs/2025/07/elevate-your-teams-code-quality-with-salesforce-code-analyzer-v5 | Names the PMD rule `AvoidSoqlInLoops`. |
| 39 | https://developer.salesforce.com/docs/platform/salesforce-code-analyzer/guide/rules-sfge.html | `AvoidDatabaseOperationInLoop`: database operations inside loops. Remediation is a SOQL for-loop or DML on a list after the loop. |
| 40 | https://developer.salesforce.com/docs/platform/salesforce-code-analyzer/guide/rules-flow.html | Flow Scanner `DbInLoop` (Get/Create/Update/Delete inside a loop; 150 DML and 100 SOQL). `MissingFaultHandler` on elements that can fail. |

The Developers Blog post "Apex Best Practices: The 15 Apex Commandments" (one trigger per object, logic outside the trigger, no DML in loops) was opened and agrees with the Apex Developer Guide. Rules cite the guide, not the blog, because the guide is the normative page.

## Decisions that apply to every check

- Read-only. Aggregate skew queries are `SELECT … GROUP BY` only, and only with `--deep`.
- A missing object or field is `NOT_EVALUATED`, not a guess.
- Code rules scan `clean_source` so comments and string contents do not match. Offsets stay aligned with the original body.
- A SOQL for-loop is the pattern source 8 recommends. It is not SOQL-inside-a-loop.
- `FOR UPDATE` inside a query is not a DML statement.
- Test classes are excluded from production-code checks (SOQL/DML in loops, `@future` in loops, `System.debug` volume, org character sum). They are included for `SeeAllData`, assertions, and empty catch (source 11: handle caught exceptions; source 12: SeeAllData).
- Platform API retirement does not retire the API version stored on a class, trigger, page, or flow (source 22). Old component versions are a maintainability finding, not "this call will 410."
- `--fail-on` stays the security score. Practices have their own score and their own fail threshold, default off.
- Top-level report `score` remains the security score so existing consumers do not change meaning.

## Checks

Severity is the rule default. A finding can be lower when the row says so. "Build" means the rule exists.

### BPA — Apex and code

| Id | Decision | Threshold | Data | Why |
| --- | --- | --- | --- | --- |
| BPA-001 | Build | Any SOQL or `Database.query` / `countQuery` / `getQueryLocator` / `Search.query` in a loop body that is not the SOQL for-loop header. High. | `apex_classes.Body`, `apex_triggers.Body` via Tooling. Cleaned source. | Sources 7, 8, 9. PMD `AvoidSoqlInLoops` is the cross-check. |
| BPA-002 | Build | Any DML keyword or `Database.insert/update/upsert/delete/undelete/merge/convertLead` in a loop body. High. | Same. | Sources 7, 8, 9. 150 DML statements. |
| BPA-003 | Build | More than one Active trigger on the same `TableEnumOrId`. Medium. | `apex_triggers` `TableEnumOrId`, `Status` when present. Missing `Status` counts the trigger. | No numeric page in the developer guide. The commandments blog and order-of-execution (source 13) say trigger order on one object is not guaranteed. Our default is "more than one." |
| BPA-004 | Build | Trigger body contains SOQL, DML, a loop, an assignment, `Trigger.new[0]` / `old[0]`, or an `if` whose condition is not only `Trigger.is*`. A body that only calls a handler, including `if (Trigger.isBefore && Trigger.isInsert)`, passes. Medium. | Trigger `Body`. | Guide source 7 shows the trigger itself doing the query. The commandments page says the trigger should delegate. Our default treats handler calls and `Trigger.is*` branches as delegation. |
| BPA-005 | Build | `Trigger.new[0]` or `Trigger.old[0]`. Medium. | Class and trigger bodies. | Source 7 prints this as the flawed pattern. |
| BPA-006 | Build | `catch (...) { }` with no other tokens after comment blanking. Medium. | Class and trigger bodies, including tests. | Source 11: always handle caught exceptions. PMD describes empty catch blocks (source 37). |
| BPA-007 | Build | A method annotated `@future` in the same class is called inside a loop. High. | Class bodies. Cross-class calls are not resolved. | Source 9: 50 future calls per invocation, and 0 in batch/future. Source 10: prefer Queueable. Our default only matches same-class `@future` methods so a coincidental name does not fire. |
| BPA-008 | Build | `ApiVersion` <= 30 medium, < 45 low, on classes and triggers. | `ApexClass.ApiVersion`, `ApexTrigger.ApiVersion`. | Source 22: component versions are not retired. 45.0 is Spring '19 (older than the three-year support window in source 21). <= 30 matches the retired platform generation. Not a 410 claim. |
| BPA-009 | Build | `LengthWithoutComments` >= 800,000 medium, >= 950,000 high. | `LengthWithoutComments`, else `len(Body)`. | Source 9: 1,000,000 characters per class. 80% and 95% are our defaults under that cap. Bytecode method size is not in Tooling, so methods are not a separate rule. |
| BPA-010 | Build | `@IsTest(SeeAllData=true)` on a class or method. Medium. `=false` passes. | Class `Body`. | Source 12. |
| BPA-011 | Build | `@IsTest` or `testmethod` method whose body has no `Assert.` and no `System.assert`. Medium. Helpers in a test class are not test methods. | Class `Body`. | Source 11. |
| BPA-012 | Build | `PercentCovered` < 75. High. No row is `NOT_EVALUATED`. | Tooling `ApexOrgWideCoverage.PercentCovered`. | Source 11. The 75% figure is the deploy gate. |
| BPA-013 | Build | A trigger with covered lines 0 and uncovered lines > 0 is high. A class under 75% is low. | `ApexCodeCoverageAggregate`. Names joined from classes and triggers when those datasets are ok. | Source 11 requires some coverage on every trigger, and 75% org-wide, not 75% per class. Per-class 75% is our default because those classes pull the org toward the deploy gate. |
| BPA-014 | Build | Latest test run has `MethodsFailed` > 0 or a result `Outcome` of `Fail` or `CompileFail`. High. No retained run is a pass (Tooling does not keep every historical run). | Tooling `ApexTestRunResult` latest row, then `ApexTestResult` filtered by `ApexTestRunResultId` or `AsyncApexJobId` when describe has that field. | Source 11: tests must complete successfully. |
| BPA-015 | Build | Sum of non-test `LengthWithoutComments` / 6,000,000. >= 80% medium, >= 90% high. | Classes and triggers. `@IsTest` classes omitted when the body is present. | Sources 9 and 25. 80% is the published "monitor" band. Scratch orgs are 10 MB; a sandbox is not distinguishable from a scratch org, so the denominator stays 6 MB. |
| BPA-016 | Build | More than 10 `System.debug` calls in one non-test class. Low. | Class `Body`. | No official count. Source 11 says debug is not coverage and is noise in production logs. Our default is 10 per class. Configurable `max_system_debug`. |

### BPF — Flow and legacy automation

| Id | Decision | Threshold | Data | Why |
| --- | --- | --- | --- | --- |
| BPF-001 | Build | Any workflow rule with `active` true. High. | Metadata `WorkflowRule` (`fullName`, `active`). `fullName` is `Object.RuleName`. Cap 100 reads. | Source 14. The date is in the past. |
| BPF-002 | Build | Active Tooling `Flow` with `ProcessType` `Workflow` or `InvocableProcess`. High. | Tooling `Flow` `Status`, `ProcessType`, `ManageableState`. Managed (`Installed`) rows are skipped. | Sources 19 and 20. `Workflow` is the record-change process. |
| BPF-003 | Build | Two or more active record-triggered flows on one object with a missing or duplicate `triggerOrder`. Medium. | Tooling `Flow` when `TriggerType` and the object field exist; else metadata `start.triggerType`, `start.object`, `triggerOrder`. | Sources 13, 16, 19. Order is how Salesforce says to remove the "not guaranteed" step. |
| BPF-004 | Build | Create, update, delete, or lookup element reachable from a loop's `nextValueConnector` before returning to the loop. High. | Metadata `Flow`, cap 25 reads. Cost record: listed, read, cap. | Sources 17, 18, 19, 40. |
| BPF-005 | Build | On flows that are not `RecordBeforeSave`, a create, update, delete, lookup, or action call with no `faultConnector`. Medium. | Same metadata projection. | Sources 17 and 40. Before-save cannot contain those DML elements (source 18), so it is not judged. Subflows are not judged: source 19 does not list `faultConnector` on `FlowSubflow`. |
| BPF-006 | Build | Flow `apiVersion` > 0 and < 45, or exactly 0 (the "unknown, created before API 50" value in source 19). Low. | Tooling `Flow.ApiVersion` or metadata `apiVersion`. | Same reasoning as BPA-008. Version 0 is the documented placeholder, so it is included. |
| BPF-007 | Build | More than 10 non-active versions (`Obsolete`, `Draft`, `InvalidDraft`) of one flow definition. Low. | Tooling `Flow` grouped by `DefinitionId`, else by label. | No official count. Source 19: only one version is active; obsolete versions still list. Our default is 10. |
| BPF-008 | Build | One object has an active trigger and an active record-triggered flow and an active workflow rule (medium). Any two of those three is low. | Triggers, flows, workflow rules. | Source 13 lists them as separate save-order steps, and Process Builder order is not guaranteed. |

### BPL — Limits

Usage is `(Max - Remaining) / Max`. Max <= 0 or a missing block is skipped. >= 90 high, >= 75 medium. No official 75/90 split exists on the limits page. Our default matches the phase brief and sits next to the 80–85% Apex watch band (source 25). Negative `Remaining` (the platform-event grace note in source 24) is over 100% and high.

| Id | Keys | Permission note |
| --- | --- | --- |
| BPL-001 | `DataStorageMB` | Missing key: not evaluated. Source 24 requires Manage Users. |
| BPL-002 | `FileStorageMB` | Same. |
| BPL-003 | `DailyApiRequests` | |
| BPL-004 | `DailyAsyncApexExecutions` | |
| BPL-005 | `DailyBulkApiBatches`, else `DailyBulkApiRequests` | |
| BPL-006 | `SingleEmail` and `MassEmail`, worst of the two | |
| BPL-007 | `HourlyPublishedPlatformEvents` and `DailyDeliveredPlatformEvents`, worst of the two | |
| BPL-008 | Custom objects whose `QualifiedApiName` ends with `__c` | Enterprise 200, Unlimited 2000 (source 27). Other editions, including Developer: not evaluated. No object-count field exists on `/limits`. |
| BPL-009 | Custom fields per object from `FieldDefinition` | Caps from source 26. >= 75% medium, >= 90% high. A truncated field list is a lower bound and is named in evidence. |

Dataset `org_limits` stores `{Name, Max, Remaining}` from `GET /limits`. It does not store anything else from that payload.

### BPD — Data model

| Id | Decision | Threshold | Data | Why |
| --- | --- | --- | --- | --- |
| BPD-001 | Build, `--deep` only | One owner, more than 10,000 rows, on Account, Contact, Lead, Case, or Opportunity. Medium. | `SELECT OwnerId, COUNT(Id) cnt FROM <Object> GROUP BY OwnerId HAVING COUNT(Id) > 10000 LIMIT 20` | Sources 4 and 28. Cap 20 groups per object. Queries, cap, and errors go in evidence. Without `--deep` the dataset is `skipped`. |
| BPD-002 | Build, `--deep` only | One AccountId with more than 10,000 Contact, Opportunity, or Case rows. Medium. | Same shape on `AccountId`. | Sources 4 and 29. Lead has no AccountId, so it is not in this query. |
| BPD-003 | Build | >= 100 custom fields on one object. Low. | `FieldDefinition` where the custom flag is true, grouped by `EntityDefinition.QualifiedApiName`. | No official "too many" below the edition cap. 100 is our default: it is well under the 500/800 caps and is the point where layouts and describes get hard to own (Easy / Intentional, source 3). Distinct from BPL-009, which is the edition cap. |
| BPD-004 | Build | On an object with at least 10 custom fields, more than half have neither `Description` nor `InlineHelpText`. Low. | `FieldDefinition.Description`, `InlineHelpText`. If neither field is on describe, not evaluated. | No official ratio. Source 3 lists documentation under readability. Our default is half, and objects with fewer than 10 fields are ignored so a new object does not fail. |
| BPD-005 | Build | Account, Contact, or Lead has no `DuplicateRule` with `IsActive` true. Low. | Tooling `DuplicateRule` `SobjectType`, `IsActive`, `DeveloperName`. | Source 35 documents active duplicate rules and a cap of five. It does not require these three objects. Our default flags a missing active rule because standard duplicate management is built for them. |
| BPD-006 | Build | More than 10 inactive validation rules on one object. Low. | Tooling `ValidationRule` `Active`, `ValidationName`, `EntityDefinition.QualifiedApiName`. | No official clutter count. Source 13 runs custom validation rules on every save. Our default is 10 inactive rules per object. |

### BPU — Access model

| Id | Decision | Threshold | Data | Why |
| --- | --- | --- | --- | --- |
| BPU-001 | Build | 20 or more custom profiles (medium). | Metadata `Profile.custom`. | Source 33: avoid "dozens or even hundreds." 20 is our default for the start of "dozens." |
| BPU-002 | Build | A permission set with `IsOwnedByProfile` false, not a group aggregate (`Type` `Group` or a `PermissionSetGroupId`), and no `PermissionSetAssignment`. Low. | `permission_sets`, `permission_set_assignments`. `PermissionSetGroupComponent` is collected when the object exists and those sets are not flagged. If that object is unavailable, evidence says group membership was not collected. | No official "delete unused sets" count. An unassigned set cannot be the persona model source 33 describes, and it is safe to report at low. |
| BPU-003 | Build | Role chain deeper than 10. Low. | `UserRole` `Id`, `ParentRoleId`, `Name`. | No official maximum. Source 28 says hierarchy moves recalculate sharing for skewed owners. Our default is 10 levels. |
| BPU-004 | Build | `CronTrigger` in `WAITING`, `ACQUIRED`, `EXECUTING`, `PAUSED`, or `BLOCKED` whose `OwnerId` is a collected user with `IsActive` false. Medium. | `CronTrigger` `Id`, `State`, `OwnerId`, `CronJobDetail.Name` when the relationship exists. | No official sentence. A scheduled job keeps running after the owner is deactivated, and nobody owns the failure mail. Source 10 describes the scheduler. Source 32 links `ScheduledApex` to `CronTrigger`. |
| BPU-005 | Build | Active `Standard` user whose username, name, or profile matches `integration\|api\|service\|etl\|sync\|mulesoft\|boomi\|informatica`, who does not have `PermissionsApiUserOnly`, and whose profile name does not contain "API Only" or "Minimum Access". Low. | `users`, `permission_sets`. | Heuristic. Source 33 wants integration users on a minimum or API-only profile plus permission sets. A named human profile on an integration identity is the mismatch. |

User access policies are not a failing rule. Sources describe them as a migration aid. There is no "you must have one" threshold. Skipped.

### BPX — UI

| Id | Decision | Threshold | Data | Why |
| --- | --- | --- | --- | --- |
| BPX-001 | Build | Active `Standard` user with `UserPreferencesLightningExperiencePreferred` false. Low. If the field is on no user row, not evaluated. | `User.UserPreferencesLightningExperiencePreferred`, added as an optional user field. | No separate "percent still on Classic" number was found. The field is the supported preference bit. Our default flags each active internal user still opted out. |
| BPX-002 | Build | A Visualforce page with `ApiVersion` < 45 or 0. Info. | `visualforce_pages`. | Inventory plus the same old-version line as BPA-008. Info so a page that is still required does not cut the health score (info weight is 0). Remediation names LWC. |
| BPX-003 | Build | An Aura bundle whose developer name has no LWC bundle of the same name. Info. | `aura_sources`, `lwc_sources`. | Aura-to-LWC is the platform direction (Code Analyzer and the LWC migration notes in the research set). A same-named LWC counts as already migrated. Info for the same reason as BPX-002. |
| BPX-004 | Build | An active Site or a Live/Active network, and no `Domain` / collected host ending in `.my.site.com`. Medium. No site and no network: pass. | `domains` (`Domain.Domain`, `DomainType`), plus `sites` and `networks` when those datasets are ok. | Source 36. The Domain object is not the org login host. The detectable enhanced-domain signal it documents is `.my.site.com`. Org My Domain (`*.my.salesforce.com`) is not on this object, so it is not guessed. |

### BPO — Operations

| Id | Decision | Threshold | Data | Why |
| --- | --- | --- | --- | --- |
| BPO-001 | Build | Among jobs in the window, `Failed` + `Aborted` is >= 10% (medium) or >= 25% (high), and there are at least 5 terminal jobs. Test `JobType`s are ignored. | `AsyncApexJob`. Window is `CreatedDate = LAST_N_DAYS:7` when describe has `CreatedDate`, else `CompletedDate`. | No official failure ratio. Source 32 defines the statuses. Our default is 10% / 25% so a single failure in a tiny sample does not fire. |
| BPO-002 | Build | Any `BatchApex` or `Queueable` with `Status` `Failed` or `NumberOfErrors` > 0 in that window. Medium. | Same dataset. | Source 32: `NumberOfErrors` is batches that failed. One failed batch is enough to list. |
| Trace flags | Skip | | `trace_flags` | MON-004 already reports active debug traces. A second finding would score the same rows twice. |
| Packages behind latest | Skip | | `installed_packages` | The installed version is on `InstalledSubscriberPackage`. The current AppExchange version is not an org field. This module does not call AppExchange. |

## Datasets added

| Dataset | API | Notes |
| --- | --- | --- |
| `org_limits` | GET `/limits` | Doctor marks it available because doctor already called `/limits`. |
| `apex_org_wide_coverage` | Tooling `ApexOrgWideCoverage` | |
| `apex_code_coverage` | Tooling `ApexCodeCoverageAggregate` | |
| `apex_test_results` | Tooling `ApexTestRunResult`, `ApexTestResult` | Latest run only. |
| `flows` | Tooling `Flow` | Optional trigger fields are describe-intersected. |
| `flow_metadata` | Metadata `Flow` | Cap 25. Projection only, not the raw graph. |
| `workflow_rules` | Metadata `WorkflowRule` | Cap 100. `active` and `fullName` only. |
| `validation_rules` | Tooling `ValidationRule` | |
| `duplicate_rules` | Tooling `DuplicateRule` | |
| `field_definitions` | `FieldDefinition` | Custom fields. Subject to `--max-records`. |
| `user_roles` | `UserRole` | |
| `cron_triggers` | `CronTrigger` | |
| `async_apex_jobs` | `AsyncApexJob` | Last 7 days when the date field exists. |
| `domains` | `Domain` | |
| `data_skew` | Aggregate SOQL | `skipped` unless `--deep`. |
| `permission_set_group_components` | `PermissionSetGroupComponent` | Optional. Unavailable is not fatal. |

`User.UserPreferencesLightningExperiencePreferred` and `ApexTrigger.Status` / `LengthWithoutComments` are optional fields on datasets that already existed.
