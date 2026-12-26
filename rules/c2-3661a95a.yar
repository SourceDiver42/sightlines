rule Sightlines_c2_3661a95a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign c2-3661a95a"
        date = "2026-12-06"
        campaign = "c2-3661a95a"
        family = ""
        hash = "18276fc6d7ebe35030621589e7572e875f98a0b1283263a6eb02a2136c01d03e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/c2-3661a95a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "lpflOldProtect" ascii
        $s4 = "processhacker" wide
        $s5 = "flNewProtect" ascii
        $s6 = "vboxservice" wide
        $s7 = "wireshark" wide
        $s8 = "vboxtray" wide
        $s9 = "vmtoolsd" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1262592 and 10 of them
}
