rule Sightlines_tlsh_422fc78b_processkiller
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-422fc78b"
        date = "2026-12-06"
        campaign = "tlsh-422fc78b"
        family = "processkiller"
        hash = "0d0a60d6d29129dbfdfd9949ac0fad1cd12ebfc305d9b22fffbcee0706b6702f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-422fc78b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "S-1-5-21-3616664827-837508766-1002032744-500" wide
        $s1 = "%SystemRoot%\\system32\\winrm.cmd" ascii
        $s2 = "C:\\Windows\\System32\\winrm.cmd" ascii
        $s3 = "win-20260909ymr" ascii
        $s4 = "*winrm.cmd" wide
        $s5 = "OwHV]2`." ascii
    condition:
        filesize < 1048576 and 6 of them
}
