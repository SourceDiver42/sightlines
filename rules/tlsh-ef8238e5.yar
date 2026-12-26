rule Sightlines_tlsh_ef8238e5_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-ef8238e5"
        date = "2026-12-08"
        campaign = "tlsh-ef8238e5"
        family = ""
        hash = "5c0d45a3a32e88be503d9176574c95cfc3f569cedc756e96432ecb35d3074606"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-ef8238e5.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "if(18 -gt 99){continue}" ascii
        $s1 = "if(39 -gt 89){continue}" ascii
        $s2 = "if(50 -gt 51){continue}" ascii
        $s3 = "if(46 -gt 64){continue}" ascii
        $s4 = "if($true){break}" ascii
        $s5 = "finally{" ascii
    condition:
        filesize < 13373926 and 6 of them
}
