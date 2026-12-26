rule Sightlines_tlsh_022dd6b2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-022dd6b2"
        date = "2026-12-23"
        campaign = "tlsh-022dd6b2"
        family = ""
        hash = "302b1e160e858602490a55e32ae2e29ddfc0bec2a188e19550cb655cdaa58f9c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-022dd6b2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Private Organization1" ascii
        $s1 = "371104235959Z0c1" ascii
        $s2 = "380114235959Z0i1" ascii
        $s3 = "260805000000Z" ascii
        $s4 = "250507000000Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 5 of them
}
