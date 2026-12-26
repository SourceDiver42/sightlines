rule Sightlines_imphash_33a482dd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-33a482dd"
        date = "2026-12-10"
        campaign = "imphash-33a482dd"
        family = ""
        hash = "089e6240f9ee9c7d413d655167b0b7d00efb5a8d6f6801894babe4e01e2d348e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-33a482dd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "CoInitializeSecurity(%s) hr=%08lX (SEC_E_OK?=%d)" ascii
        $s1 = "  <assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"amd64\" name=\"Windows.Shell\" type=\"win32" ascii
        $s2 = "&GNU C17 12 20220819 -m64 -mtune=generic -march=x86-64 -g -O2 -fno-PIE" ascii
        $s3 = ";GNU C17 12 20220819 -m64 -mtune=generic -march=x86-64 -g -O2 -fno-PIE" ascii
        $s4 = "9GNU C17 12 20220819 -m64 -mtune=generic -march=x86-64 -g -O2 -fno-PIE" ascii
        $s5 = "-GNU C17 12 20220819 -m64 -mtune=generic -march=x86-64 -g -O2 -fno-PIE" ascii
        $s6 = "usage: %s chrome|edge <b64file> none|static|dynamic|both|none-pkt|static-pkt|dynamic-pkt|both-pkt [o" ascii
        $s7 = ".rdata$.refptr._MINGW_INSTALL_DEBUG_MATHERR" ascii
        $s8 = "    <security><requestedPrivileges><requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/></re" ascii
        $s9 = "/usr/x86_64-w64-mingw32/include/psdk_inc" ascii
        $s10 = "The result is too small to be represented (UNDERFLOW)" ascii
        $s11 = "input b64=%d rawlen=%d magic=%02X%02X%02X%02X" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5723600 and 9 of them
}
