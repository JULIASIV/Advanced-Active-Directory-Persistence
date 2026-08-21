# Defensive Threat Model

## Scope

This document models the risk of unauthorized access to gMSA password-retrieval permissions and suspicious modifications to the directory objects that govern service identity behavior. It is designed for defenders, auditors, and authorized incident responders.

The model does **not** describe how to extract domain secrets or calculate passwords. It treats secret material as out of scope and focuses on observable metadata, authorization, and response.

## Assets

| Asset | Why it matters | Defensive control |
|---|---|---|
| gMSA directory object | Defines the service identity and related metadata. | Least privilege, owner assignment, lifecycle review, protected change auditing. |
| Password-retrieval allow-list | Determines which hosts or principals can request the managed password through normal domain mechanisms. | Explicit host allow-list, narrow groups, periodic access review, alerting on changes. |
| Domain controllers | Authoritative source of directory state and audit events. | Centralized logging, restricted administration, time synchronization, backup and recovery controls. |
| Service hosts | Run workloads under the gMSA identity. | Host inventory, endpoint telemetry, service configuration baselines, patching, and isolation. |
| Change records | Establish whether a directory change was authorized. | Ticket correlation, separation of duties, peer review, and immutable audit retention. |

## Threat scenarios

| Scenario | Observable signal | Initial response |
|---|---|---|
| Retrieval scope expanded to a broad group | Event `5136` on a gMSA-related attribute; inventory finding `GMSA003`. | Validate the actor, source host, before/after values, and change ticket. Remove excess scope through approved administration if unauthorized. |
| Privileged identity added to retrieval scope | Inventory finding `GMSA002`; related directory change event. | Treat as high priority. Review privileged-account activity, session origin, and all recent changes to the account. |
| Unusual directory-service access | Event `4662` referencing a gMSA-related property. | Correlate volume, actor, source host, and timing with normal administration. Do not infer compromise from one event alone. |
| Unexpected delegation-related computer change | Event `4742` with a delegation-related attribute. | Validate provisioning activity and inspect the target computer’s service configuration and recent logons. |
| Orphaned or weakly governed service identity | Findings `GMSA005` or `GMSA007`. | Identify the service owner, confirm business need, and retire or correct the account through change control. |

## Triage workflow

1. **Preserve evidence.** Export the relevant security events, directory object metadata, change ticket, host telemetry, and timestamps. Keep the original event fields intact and hash any evidence bundle according to local procedure.

2. **Validate authorization.** Determine whether the actor, source host, and time match an approved identity-management or service-management change. The detector’s approved-actor list is a triage aid, not an authorization system.

3. **Compare before and after state.** Identify exactly which retrieval principal or delegation attribute changed. Avoid copying secret-bearing attributes into tickets or reports.

4. **Contain carefully.** If the change is unauthorized, follow the organization’s incident process. Typical approved actions may include disabling or isolating an affected service host, removing an unauthorized principal, rotating or resetting impacted service credentials through supported administrative procedures, and protecting the relevant accounts.

5. **Scope the review.** Search for related changes to other gMSAs, privileged groups, computer-account delegation attributes, service installation, scheduled tasks, and logon activity during the same time window.

6. **Recover and learn.** Restore the intended least-privilege state, document the root cause, add a regression test or detection rule, and confirm that log retention and SACL coverage are sufficient.

## Detection engineering notes

Microsoft’s guidance says Directory Service Changes auditing depends on configured SACLs and records changes to objects on domain controllers [1]. Therefore, a missing event is not proof that no change occurred. Teams should validate audit policy, SACL coverage, event forwarding, clock synchronization, and retention before relying on absence of evidence.

The detector intentionally prefers explainable alerts over opaque scoring. In a production SIEM, add enrichment for actor risk, source host, change-ticket ID, directory partition, object GUID, and before/after values while applying data minimization to avoid secret collection.

## References

[1]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes "Microsoft Learn: Audit Directory Service Changes"
