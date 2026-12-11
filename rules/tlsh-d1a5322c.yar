rule Sightlines_tlsh_d1a5322c_wardenstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-d1a5322c"
        date = "2026-12-06"
        campaign = "tlsh-d1a5322c"
        family = "wardenstealer"
        hash = "84d676414d3611ab5d4a00304673e698098d116ec5361e1bab46c9ec67fa9e88"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-d1a5322c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "RT_MANIFEST" wide
        $s1 = "D$ H3L$ H3" ascii
        $s2 = "x`I96t[I" ascii
        $s3 = "L$HH1D$ " ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1769472 and 4 of them
}
