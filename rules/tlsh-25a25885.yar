rule Sightlines_tlsh_25a25885_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-25a25885"
        date = "2026-12-21"
        campaign = "tlsh-25a25885"
        family = ""
        hash = "b45a9c97707328fea8aba8797575e8ccb10c65b12b0b9c1e4979c5ccb28ea788"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-25a25885.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "@SUVWAVAWL" ascii
        $s1 = "D$,9D$$slH" ascii
        $s2 = "H USVWAVH" ascii
        $s3 = "D8l$Pt!H" ascii
        $s4 = "l,0<6wpH" ascii
        $s5 = "~&D8mPt " ascii
        $s6 = "D$x9D$,v" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 7 of them
}
