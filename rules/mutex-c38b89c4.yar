rule Sightlines_mutex_c38b89c4_formbook
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign mutex-c38b89c4"
        date = "2026-11-10"
        campaign = "mutex-c38b89c4"
        family = "formbook"
        hash = "1f4634a69f588ba477b80d67fe65dabfa2fa2f69642e76f315a32f70b3ce0757"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/mutex-c38b89c4.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "Segoe UI" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1540096 and 4 of them
}
