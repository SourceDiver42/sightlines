rule Sightlines_imphash_1b305e1a_agenttesla
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-1b305e1a"
        date = "2026-12-24"
        campaign = "imphash-1b305e1a"
        family = "agenttesla"
        hash = "c1cd9cfab56ded4db2e3ac6e4bd7bc4bc83e757fadaa5b6d764c42f94a5cf887"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-1b305e1a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "\\Microsoft.NET\\FrameworkFramework64v2.0.50727v4.0.30319\\*.exeregasm.exeinstallutil.exeregsvr32.exems" ascii
        $s1 = "t$PL9|$0tFH" ascii
        $s2 = "SystemRoot=" wide
        $s3 = "D$P;D$0uhH" ascii
        $s4 = "build.exe" ascii
        $s5 = "L;d$0s J" ascii
        $s6 = "H;D$0q H" ascii
        $s7 = "L$Xf;D$t" ascii
        $s8 = "L;d$0s$H" ascii
        $s9 = "H;t$Xt\"H" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 12863720 and 10 of them
}
