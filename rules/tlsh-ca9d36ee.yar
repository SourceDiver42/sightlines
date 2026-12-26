rule Sightlines_tlsh_ca9d36ee_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-ca9d36ee"
        date = "2026-12-21"
        campaign = "tlsh-ca9d36ee"
        family = ""
        hash = "31617140f754749c60127696ac7c418d2ee04ad6313d9a452c6631dadfe609a1"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-ca9d36ee.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "T$0H;T$(taH" ascii
        $s1 = "/POSIX_VH" ascii
        $s2 = "O(H;y ulH" ascii
        $s3 = "T$@AXAYH" ascii
        $s4 = "twM9t$ u" ascii
        $s5 = "AVAUATUS1" ascii
        $s6 = "AWAVAUATL" ascii
        $s7 = "AWAVAUATM" ascii
        $s8 = "C@H+C8H9" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 7 of them
}
