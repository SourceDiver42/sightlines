rule Sightlines_tlsh_7f00158d_xworm
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7f00158d"
        date = "2026-11-29"
        campaign = "tlsh-7f00158d"
        family = "xworm"
        hash = "1e5b9bab758100b6c95f269e33e344ee4d530f7dc392a585e68d36ce541bf053"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7f00158d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" wide
        $s4 = "Content-Type: application/x-www-form-urlencoded" wide
        $s5 = "4System.Web.Services.Protocols.SoapHttpClientProtocol" ascii
        $s6 = "http://ip-api.com/line/?fields=hosting" wide
        $s7 = "Select * from Win32_ComputerSystem" wide
        $s8 = "-ExecutionPolicy Bypass -File \"" wide
        $s9 = "Select * from AntivirusProduct" wide
        $s10 = "m_MyWebServicesObjectProvider" ascii
        $s11 = "ThreadSafeObjectProvider`1" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
