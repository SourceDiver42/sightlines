rule Sightlines_tlsh_be9bd3cd_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-be9bd3cd"
        date = "2026-12-23"
        campaign = "tlsh-be9bd3cd"
        family = "mirai"
        hash = "1e1025b610c2fcc2aa14263ad3f4be3b4acf3eb622d1400303d4b3f11601fb82"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-be9bd3cd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "aL:gU[IFRJ1 |>" ascii
        $s1 = "UtX4cI{AY0:" ascii
        $s2 = "8Kj\"O)Yx" ascii
        $s3 = "WO5Oc[_/" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 4 of them
}
