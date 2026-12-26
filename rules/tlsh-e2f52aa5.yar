rule Sightlines_tlsh_e2f52aa5_xworm
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e2f52aa5"
        date = "2026-12-20"
        campaign = "tlsh-e2f52aa5"
        family = "xworm"
        hash = "2b463c5c6e017c123a18f632485276072a9595e1ca42cea729657c3f5a3a9e23"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e2f52aa5.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "Content-Type: application/x-www-form-urlencoded" wide
        $s4 = "4System.Web.Services.Protocols.SoapHttpClientProtocol" ascii
        $s5 = "-ExecutionPolicy Bypass -File \"" wide
        $s6 = "Select * from AntivirusProduct" wide
        $s7 = "ThreadSafeObjectProvider`1" ascii
        $s8 = "capGetDriverDescriptionA" ascii
        $s9 = "shutdown.exe /f /r /t 0" wide
        $s10 = "capCreateCaptureWindowA" ascii
        $s11 = "shutdown.exe /f /s /t 0" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
