rule Sightlines_contacted_a08703ff_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-a08703ff"
        date = "2026-11-14"
        campaign = "contacted-a08703ff"
        family = ""
        hash = "2d8e579b7991a5520ee6b72db2d1856334c845eaac2ff34ae1940195d4e656c9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-a08703ff.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "Segoe UI" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1667072 and 4 of them
}
