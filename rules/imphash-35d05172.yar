rule Sightlines_imphash_35d05172_adaptixc2
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-35d05172"
        date = "2026-12-07"
        campaign = "imphash-35d05172"
        family = "adaptixc2"
        hash = "555912ee5ab031467da2fc69911ae1bd86eb01e1733742360ae9e0849bad9059"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-35d05172.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "%d bit pseudo relocation at %p out of range, targeting %p, yielding the value %p." ascii
        $s1 = "Undefined symbol" ascii
        $s2 = "_Z11GetVersionsv" ascii
        $s3 = "D$hf9E u2" ascii
        $s4 = "AUATWVSH" ascii
        $s5 = "file.dll" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 6 of them
}
