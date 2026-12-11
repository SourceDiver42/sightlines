rule Sightlines_tlsh_c9079ddc_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c9079ddc"
        date = "2026-12-09"
        campaign = "tlsh-c9079ddc"
        family = ""
        hash = "076bdc30009a308facfc1256f8d9da9fa641268ba7a1c094ab4252d2cccdb006"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c9079ddc.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "t:Pj ShX" ascii
        $s1 = "t:Pj VhX" ascii
        $s2 = "Hu+QQj:V" ascii
        $s3 = "PPSVWRh@" ascii
        $s4 = "WL3G 3W$" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 5 of them
}
