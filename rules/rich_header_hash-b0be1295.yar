rule Sightlines_rich_header_hash_b0be1295_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign rich_header_hash-b0be1295"
        date = "2026-12-04"
        campaign = "rich_header_hash-b0be1295"
        family = ""
        hash = "3fb93ba46a4e2491d68e26a2d29350c6d730ec484183e768d3d1c5f507c06f5d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/rich_header_hash-b0be1295.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "10.0.26100.9278 (WinBuild.160101.0800)" wide
        $s1 = "ShutdownLockAppHostServer" ascii
        $s2 = "LockHostingFramework.dll" wide
        $s3 = "lockhostingframework.dll" ascii
        $s4 = "StartLockAppHostServer" ascii
        $s5 = "wsprintfA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 6 of them
}
