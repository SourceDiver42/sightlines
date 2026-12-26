rule Sightlines_tlsh_1ac2dce8_wannacry
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1ac2dce8"
        date = "2026-12-22"
        campaign = "tlsh-1ac2dce8"
        family = "wannacry"
        hash = "1de3975ae0302a9e1fcf98a592ce0fd136d6a4c34fc0fa526af619c112644ed3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1ac2dce8.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "@\\Device\\HarddiskVolume2\\Windows\\Prefetch\\RUNONCE.EXE-D0649312.pf" wide
        $s1 = "A\\Device\\HarddiskVolume2\\Windows\\Prefetch\\AVGUIRNX.EXE-006CD133.pfp" wide
        $s2 = "@\\Device\\HarddiskVolume2\\Windows\\Prefetch\\SVCHOST.EXE-80F4A784.pf" wide
        $s3 = "A\\Device\\HarddiskVolume2\\Windows\\Prefetch\\TASKHOST.EXE-7238F31D.pf" wide
        $s4 = "@\\Device\\HarddiskVolume2\\Windows\\Prefetch\\DLLHOST.EXE-766398D2.pf" wide
        $s5 = "@\\Device\\HarddiskVolume2\\Windows\\Prefetch\\CONHOST.EXE-1F3E9D7E.pf\\p" wide
        $s6 = "~\\Device\\HarddiskVolume2\\ProgramData\\Microsoft\\Windows\\Caches\\{7CD55808-3D38-4DD5-90C9-62F0E6EE60D4}" wide
        $s7 = "A\\Device\\HarddiskVolume2\\Windows\\Prefetch\\WERFAULT.EXE-E69F695A.pfp" wide
        $s8 = ">\\Device\\HarddiskVolume2\\Windows\\Prefetch\\VPROT.EXE-D7ED8096.pf" wide
        $s9 = "?\\Device\\HarddiskVolume2\\Windows\\Prefetch\\FIXCFG.EXE-B7C292BE.pf" wide
        $s10 = "Q\\Device\\HarddiskVolume2\\Windows\\Temp\\avg-3778490c-65ff-4631-9fd1-8f2e97842712.tmp" wide
        $s11 = "{\\Device\\HarddiskVolume2\\Windows\\Performance\\WinSAT\\DataStore\\2016-02-02 17.08.06.946 Formal.Assessm" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 10596352 and 12 of them
}
