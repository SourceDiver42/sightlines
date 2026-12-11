rule Sightlines_contacted_4da46fcb_njrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-4da46fcb"
        date = "2026-12-04"
        campaign = "contacted-4da46fcb"
        family = "njrat"
        hash = "1a742e43443ca22effa0b9ab56411ddc626f9ec14c8b2f81275e3008a3bd34ea"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-4da46fcb.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "https://backdoor.hi88deal.com" wide
        $s4 = "http://backdoor.hi88deal.com" wide
        $s5 = ".NETFramework,Version=v4.8" ascii
        $s6 = "https://www.hi88deal.com" wide
        $s7 = "processInformationLength" ascii
        $s8 = "https://c2.hi88deal.com" wide
        $s9 = "currentAssemblyFileInfo" ascii
        $s10 = "GetForegroundWindowTitle" ascii
        $s11 = "http://www.hi88deal.com" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
