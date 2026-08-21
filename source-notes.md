# Verified source notes

The following notes were verified from Microsoft Learn pages during project preparation.

1. Microsoft’s gMSA overview describes gMSAs as domain accounts whose password management is handled by Windows and explains that the Key Distribution Service supplies key material used by the domain controller to compute the gMSA password. It also states that member hosts can obtain current and preceding password values through a domain controller. Source: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview

2. Microsoft’s Audit Directory Service Changes guidance states that the policy generates directory-service audit events when configured AD DS objects change, that events depend on matching SACLs, and that the subcategory logs on domain controllers. The event list includes 5136 for modification, 5137 for creation, 5138 for undelete, 5139 for move, and 5141 for deletion. Source: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes

These notes support the defensive scope of gmsa-guard: inventory metadata, access-scope review, and event-based change detection only. The tool does not collect or process secrets.
