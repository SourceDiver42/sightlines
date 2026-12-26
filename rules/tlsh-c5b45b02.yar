rule Sightlines_tlsh_c5b45b02_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c5b45b02"
        date = "2026-12-03"
        campaign = "tlsh-c5b45b02"
        family = ""
        hash = "33d8602aed36fe79406f2f1742c808e454dab20d60f05198b82d389089023669"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c5b45b02.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\"ParentIH" ascii
        $s1 = "&usermodH" ascii
        $s2 = "-03j9/VlH" ascii
        $s3 = "3gUpa/-FH" ascii
        $s4 = "403 ForbH" ascii
        $s5 = "GtvRsdC7H" ascii
        $s6 = "ICVsKakPH" ascii
        $s7 = "Length: H" ascii
        $s8 = "Non-authH" ascii
        $s9 = "TYGmdiXIH" ascii
        $s10 = "Tbyxwz-PH" ascii
        $s11 = "VERSION=H" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
