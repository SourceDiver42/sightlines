rule Sightlines_tlsh_8a061683_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-8a061683"
        date = "2026-12-10"
        campaign = "tlsh-8a061683"
        family = "mirai"
        hash = "523db43eac031043521e0a8a7d0c30eb13d5bd66bb3096cec9be38a8895ea13e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-8a061683.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " @N^NuNuNV" ascii
        $s1 = "dropbear" ascii
        $s2 = " @N^NuNV" ascii
        $s3 = " OHWHQHy" ascii
        $s4 = "HN^NuNuNV" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 5 of them
}
