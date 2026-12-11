rule Sightlines_tlsh_41278b96_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-41278b96"
        date = "2026-12-10"
        campaign = "tlsh-41278b96"
        family = "mirai"
        hash = "170e8c9ab5ffc4e00fb8333200e7c09e8b4fe0cfbea16600fe01702b9f106a23"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-41278b96.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "info_hash" ascii
        $s1 = "get_peers" ascii
        $s2 = "dropbear" ascii
        $s3 = "AWAVAUATD" ascii
        $s4 = "T$HHcT$X" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 5 of them
}
