rule Sightlines_tlsh_e7fa04b1_xworm
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e7fa04b1"
        date = "2026-12-20"
        campaign = "tlsh-e7fa04b1"
        family = "xworm"
        hash = "1891b91cbe07657794700e6c8eab5ef7a4c64ed0fb8ab1e1f14fdef66c074386"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e7fa04b1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "Content-Type: application/x-www-form-urlencoded" wide
        $s4 = "4System.Web.Services.Protocols.SoapHttpClientProtocol" ascii
        $s5 = "-ExecutionPolicy Bypass -File \"" wide
        $s6 = "Select * from AntivirusProduct" wide
        $s7 = "m_MyWebServicesObjectProvider" ascii
        $s8 = "OfflineKeylogger Not Enabled" wide
        $s9 = "ThreadSafeObjectProvider`1" ascii
        $s10 = "m_ComputerObjectProvider" ascii
        $s11 = "VB$AnonymousDelegate_0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
