rule Sightlines_imphash_c8970ba7_remusstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-c8970ba7"
        date = "2026-12-08"
        campaign = "imphash-c8970ba7"
        family = "remusstealer"
        hash = "291bb3cff186459275848109b564e47a4ba34accf4e8c52ac7f75740583ef97e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-c8970ba7.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "-NoProfile -NonInteractive -WindowStyle Hidden -Command \"Add-MpPreference -ExclusionPath '" wide
        $s1 = "-NoProfile -NonInteractive -WindowStyle Hidden -Command \"Set-MpPreference -DisableRealtimeMonitoring" wide
        $s2 = "    <security><requestedPrivileges><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/></re" ascii
        $s3 = "'; Add-MpPreference -ExclusionProcess '" wide
        $s4 = "WindowsPowerShell\\v1.0\\powershell.exe" wide
        $s5 = "api-ms-win-crt-private-l1-1-0.dll" ascii
        $s6 = "-AddExclusion -ExclusionPath \"" wide
        $s7 = "\" /installed /no-decoy /silent" wide
        $s8 = "questedPrivileges></security>" ascii
        $s9 = "WldpIsClassInApprovedList" ascii
        $s10 = "\" /delayed /elevated /force" wide
        $s11 = "\" /sc onlogon /rl highest" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 5058288 and 12 of them
}
