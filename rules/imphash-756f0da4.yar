rule Sightlines_imphash_756f0da4_rhadamanthys
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-756f0da4"
        date = "2026-12-10"
        campaign = "imphash-756f0da4"
        family = "rhadamanthys"
        hash = "0a604c18decda2ce7adb86f30c5f492e9602dd1a46d89f0361ad298d9b43c368"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-756f0da4.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "          name=\"Microsoft.Windows.Common-Controls\"" ascii
        $s2 = "          processorArchitecture=\"*\"" ascii
        $s3 = "g/2001/XMLSchema-instance\">" ascii
        $s4 = "HlPGo<RZ0=(Th;e758L" ascii
        $s5 = "8t-DIzxq*cjL1&%PH" ascii
        $s6 = "ty \\F1X%d:)bC|JDS" ascii
        $s7 = "V%u^HJ+b(A3WdJIA " ascii
        $s8 = "q )WNiV;X4^o1$Ja" ascii
        $s9 = "tr-lkZ38su}f95SB" ascii
        $s10 = "~qwVuMIOZB>+H^RT" ascii
        $s11 = " 9v-~ZPkMgZ|IlXY" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 9570304 and 12 of them
}
