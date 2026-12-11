rule Sightlines_tlsh_756e8480_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-756e8480"
        date = "2026-12-07"
        campaign = "tlsh-756e8480"
        family = ""
        hash = "2e83724f0596a0a3b9b3eb7e66fb97d3cf0731254d0a09fa17ace412c1c25b47"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-756e8480.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "aL:gU[IFRJ1 |>" ascii
        $s1 = "UtX4cI{AY0:" ascii
        $s2 = "1qE@Vf#!h" ascii
        $s3 = "8Kj\"O)Yx" ascii
        $s4 = "H9~l?OeK" ascii
        $s5 = "TPn;V3UL" ascii
        $s6 = "a*1MhdS%" ascii
        $s7 = "i+Tq0?pF" ascii
        $s8 = "WO5Oc[_/" ascii
        $s9 = "X,E'wksk" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 9 of them
}
