rule Sightlines_contacted_2dba0795_masslogger
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-2dba0795"
        date = "2026-12-10"
        campaign = "contacted-2dba0795"
        family = "masslogger"
        hash = "20166d7c6094cd7a03229898a379a0b672cf5554e72f9a30d276df8c06e4fb1d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-2dba0795.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = ".NET Framework 4.5" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1619968 and 4 of them
}
