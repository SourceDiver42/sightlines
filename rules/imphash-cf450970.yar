rule Sightlines_imphash_cf450970_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-cf450970"
        date = "2026-11-30"
        campaign = "imphash-cf450970"
        family = ""
        hash = "646122cad6b4f7c38fb3afe48c78d35bc2601037f33738aec580563489e87b5f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-cf450970.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "QueryFullProcessImageNameA" ascii
        $s1 = "Local\\WDPROD" ascii
        $s2 = "ncrthost.dll" ascii
        $s3 = "Local\\WDS" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 4 of them
}
