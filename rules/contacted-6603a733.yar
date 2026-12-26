rule Sightlines_contacted_6603a733_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-6603a733"
        date = "2026-12-25"
        campaign = "contacted-6603a733"
        family = "mirai"
        hash = "170e8c9ab5ffc4e00fb8333200e7c09e8b4fe0cfbea16600fe01702b9f106a23"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-6603a733.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "info_hash" ascii
        $s1 = "get_peers" ascii
        $s2 = "dropbear" ascii
        $s3 = "tZtarget" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 4 of them
}
