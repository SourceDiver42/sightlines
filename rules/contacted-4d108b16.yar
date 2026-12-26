rule Sightlines_contacted_4d108b16_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-4d108b16"
        date = "2026-11-22"
        campaign = "contacted-4d108b16"
        family = ""
        hash = "03032884e0d35331d80d1159bbbcaa9ba064d93a703f181de05220cfbedea4e0"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-4d108b16.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "R%SGdFe^M)" ascii
        $s1 = "LAoZ}HW3<" ascii
        $s2 = "broer_deep" ascii
        $s3 = "#ZX+?2Fv" ascii
        $s4 = "25hbe<-y" ascii
        $s5 = "6PL9oSDK" ascii
        $s6 = "t(D8;t#A" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1267786 and 7 of them
}
