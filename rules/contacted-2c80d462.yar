rule Sightlines_contacted_2c80d462_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-2c80d462"
        date = "2026-12-10"
        campaign = "contacted-2c80d462"
        family = ""
        hash = "6cfee894c99421e48a373806d61b415d79f6cf90dd3061afb192ede01010fc70"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-2c80d462.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "XPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPADDINGPADDINGXXPAD" ascii
        $s1 = "Windows Maintenance" wide
        $s2 = "2000-01-01T00:00:00" wide
        $s3 = "9p@u(D93t#D9" ascii
        $s4 = "D$PH9D$ t&H" ascii
        $s5 = "L$v8\\$vt*8Y" ascii
        $s6 = "T$v8\\$vt?8Z" ascii
        $s7 = "D$8H9D$0s_H" ascii
        $s8 = "D$8H9D$0t*H" ascii
        $s9 = "D$@H9D$8t\"H" ascii
        $s10 = "D$PH9D$@sJH" ascii
        $s11 = "H+D$HH;D$Ps" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 37495800 and 12 of them
}
