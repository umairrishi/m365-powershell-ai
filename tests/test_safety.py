from pathlib import Path

import pytest

from m365ai.safety import scan, strip_comments

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def rule_ids(script: str) -> set[str]:
    return {f.rule_id for f in scan(script).findings}


def test_safe_example_has_no_findings():
    report = scan((EXAMPLES / "safe-teams-phone-report.ps1").read_text())
    assert report.findings == []
    assert report.risk == "low"
    assert report.modules == ["MicrosoftTeams"]


def test_risky_example_is_high_risk():
    report = scan((EXAMPLES / "risky-cleanup.ps1").read_text())
    assert report.risk == "high"
    ids = {f.rule_id for f in report.findings}
    for expected in ["SEC-001", "SEC-002", "SEC-003", "SEC-004", "M365-001",
                     "M365-004", "M365-005", "DEP-001", "SEC-005"]:
        assert expected in ids, f"{expected} not detected"


@pytest.mark.parametrize("line, rule", [
    ("Remove-Mailbox -Identity jdoe", "M365-001"),
    ("Remove-MgGroup -GroupId $id", "M365-001"),
    ("New-ComplianceSearchAction -SearchName 'x' -Purge -PurgeType HardDelete", "M365-002"),
    ("Set-OrganizationConfig -OAuth2ClientProfileEnabled $false", "M365-004"),
    ("Revoke-MgUserSignInSession -UserId $u", "M365-006"),
    ("Disable-Mailbox jdoe -Confirm:$false", "M365-007"),
    ("Invoke-Expression $cmd", "SEC-003"),
    ("Add-MailboxPermission -Identity ceo -User bob -AccessRights FullAccess", "SEC-006"),
    ("Set-ExecutionPolicy Unrestricted", "SEC-007"),
    ("Connect-AzureAD", "DEP-002"),
    ("Get-MsolUser -All", "DEP-001"),
    ("Connect-MgGraph", "BP-001"),
])
def test_individual_rules(line, rule):
    assert rule in rule_ids(line)


def test_comments_are_ignored():
    script = "# Remove-Mailbox -Identity jdoe\n<#\nRemove-MgUser -UserId x\n#>\nGet-Mailbox\n"
    assert scan(script).findings == []


def test_hash_inside_string_is_not_a_comment():
    code = dict(strip_comments('Write-Host "Ticket #42"; Remove-Team -GroupId $g'))
    assert "Remove-Team" in code[1]


def test_backtick_continuation_is_joined():
    script = "Get-Mailbox -ResultSize Unlimited `\n  | Set-Mailbox -HiddenFromAddressListsEnabled $true\n"
    assert "M365-005" in rule_ids(script)


def test_filtered_bulk_change_is_not_flagged_as_bulk():
    script = "Get-Mailbox -Filter \"Department -eq 'Sales'\" | Set-Mailbox -CustomAttribute1 Sales"
    assert "M365-005" not in rule_ids(script)


def test_generic_remove_not_duplicated_when_specific_rule_hits():
    ids = [f.rule_id for f in scan("Remove-MgUser -UserId x").findings]
    assert "M365-001" in ids and "M365-006" not in ids


def test_graph_connect_with_scopes_passes_and_scopes_are_listed():
    report = scan('Connect-MgGraph -Scopes "User.Read.All","Group.Read.All"')
    assert "BP-001" not in {f.rule_id for f in report.findings}
    assert report.graph_scopes == ["User.Read.All", "Group.Read.All"]


def test_whatif_hint_cleared_when_whatif_present():
    assert "BP-002" in rule_ids("Remove-Mailbox jdoe")
    assert "BP-002" not in rule_ids("Remove-Mailbox jdoe -WhatIf")


def test_at_or_above():
    report = scan("Disable-Mailbox jdoe -WhatIf")
    assert report.risk == "medium"
    assert report.at_or_above("medium")
    assert not report.at_or_above("high")


# --- Bulk changes (M365-005) ------------------------------------------------

def bulk(script: str) -> list:
    return [f for f in scan(script).findings if f.rule_id == "M365-005"]


@pytest.mark.parametrize("script", [
    "Get-CsOnlineUser | Grant-CsTeamsMeetingPolicy -PolicyName Restricted",
    "Get-CsOnlineUser | ForEach-Object { Grant-CsTeamsMeetingPolicy -Identity $_.UserPrincipalName -PolicyName X }",
    "Get-CsOnlineUser | ForEach-Object {\n  $upn = $_.UserPrincipalName\n  Grant-CsTeamsCallingPolicy -Identity $upn -PolicyName X\n}",
    "Get-MgUser -All | ForEach-Object { Update-MgUser -UserId $_.Id -AccountEnabled:$false }",
    "$users = Get-MgUser -All\nforeach ($u in $users) {\n  Update-MgUser -UserId $u.Id -AccountEnabled:$false\n}",
    "$users = Get-MgUser -All\nforeach ($u in $users)\n{\n  Update-MgUser -UserId $u.Id -Department X\n}",
    "foreach ($t in (Get-Team)) { Set-Team -GroupId $t.GroupId -AllowGuestCreateUpdateChannels $true }",
    "$teams = Get-Team\n$teams | ForEach-Object { Add-TeamUser -GroupId $_.GroupId -User x@contoso.com }",
    "Get-Mailbox | Set-Mailbox -AuditEnabled $true",
    "Get-Mailbox -ResultSize Unlimited |\n  Set-Mailbox -AuditEnabled $true",
])
def test_unfiltered_bulk_changes_are_high_risk(script):
    found = bulk(script)
    assert len(found) == 1 and found[0].severity == "high"


@pytest.mark.parametrize("script", [
    "Get-CsOnlineUser -Identity jdoe | Grant-CsTeamsMeetingPolicy -PolicyName X",
    "Get-CsOnlineUser -Filter \"Department -eq 'Sales'\" | Grant-CsTeamsMeetingPolicy -PolicyName X",
    "Get-CsOnlineUser | Where-Object { $_.Department -eq 'Sales' } | Grant-CsTeamsMeetingPolicy -PolicyName X",
    "$u = Get-MgUser -All | Where-Object Department -eq 'Sales'\nforeach ($x in $u) { Update-MgUser -UserId $x.Id -City Y }",
    "$u = Get-MgUser -All\n$u = Get-MgUser -Filter \"city eq 'Peoria'\"\nforeach ($x in $u) { Update-MgUser -UserId $x.Id -City Y }",
    "Get-Mailbox jdoe | Set-Mailbox -CustomAttribute1 X",
    "Get-Team | Export-Csv teams.csv",
    "Get-MgUser -All | ForEach-Object { Add-Content log.txt $_.Id }",
    "foreach ($u in $users) { Update-MgUser -UserId $u.Id -City Y }",
    "Get-MgUser -All | Select-Object -First 5 | Update-MgUser -City Y",
])
def test_targeted_or_read_only_scripts_are_not_bulk(script):
    assert bulk(script) == []


def test_conditional_loop_is_medium():
    script = "$u = Get-MgUser -All\nforeach ($x in $u) {\n  if ($x.City -eq 'Y') {\n    Update-MgUser -UserId $x.Id -City Z\n  }\n}"
    assert [f.severity for f in bulk(script)] == ["medium"]


def test_bulk_finding_points_at_the_changing_line():
    script = "$users = Get-MgUser -All\nforeach ($u in $users) {\n  Update-MgUser -UserId $u.Id -City Y\n}"
    assert bulk(script)[0].line == 3


@pytest.mark.parametrize("line, rule", [
    ("Update-MgUser -UserId x -AccountEnabled:$false", "M365-008"),
    ("Update-MgUser -UserId x -BodyParameter @{ AccountEnabled = $false }", "M365-008"),
    ("Set-CsTeamsMeetingPolicy -Identity Global -AllowCloudRecording $false", "M365-004"),
    ("Grant-CsTeamsMeetingPolicy -Global -PolicyName X", "M365-004"),
])
def test_teams_global_and_account_rules(line, rule):
    assert rule in rule_ids(line)


def test_named_policy_is_not_tenant_wide():
    assert "M365-004" not in rule_ids("Set-CsTeamsMeetingPolicy -Identity Sales -AllowCloudRecording $false")


def test_printed_text_is_not_scanned_but_subexpressions_are():
    assert scan('Write-Host "Do not run Remove-Team here"').findings == []
    assert "M365-001" in rule_ids('Write-Host "$(Remove-Team -GroupId $g)"')


def test_finding_shows_the_full_line():
    line = "Get-CsOnlineUser | Grant-CsTeamsMeetingPolicy -PolicyName X"
    assert bulk(line)[0].code == line
