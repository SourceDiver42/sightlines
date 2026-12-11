rule Sightlines_tlsh_28c7b1bc_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-28c7b1bc"
        date = "2026-12-10"
        campaign = "tlsh-28c7b1bc"
        family = "mirai"
        hash = "137feb96663c176eab32d718b08f3011c4f723fec35dff5bb261bb20e7abb104"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-28c7b1bc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "aL:gU[IFRJ1 |>" ascii
        $s1 = "UtX4cI{AY0:" ascii
        $s2 = "8Kj\"O)Yx" ascii
        $s3 = "H9~l?OeK" ascii
        $s4 = "TPn;V3UL" ascii
        $s5 = "WO5Oc[_/" ascii
        $s6 = "X,E'wksk" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 7 of them
}
