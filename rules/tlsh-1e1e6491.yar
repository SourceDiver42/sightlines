rule Sightlines_tlsh_1e1e6491_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1e1e6491"
        date = "2026-11-28"
        campaign = "tlsh-1e1e6491"
        family = ""
        hash = "6059746b8994c2265884470df0cb145f4cc3fa4b077492d5ad53d08de80aa526"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1e1e6491.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Non-authH" ascii
        $s1 = "e answerH" ascii
        $s2 = "nslookupH" ascii
        $s3 = "AWAVAUATSL" ascii
        $s4 = "ddress: H" ascii
        $s5 = "oritativH" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 6 of them
}
