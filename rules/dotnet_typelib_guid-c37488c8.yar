rule Sightlines_dotnet_typelib_guid_c37488c8_sheetrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-c37488c8"
        date = "2026-12-09"
        campaign = "dotnet_typelib_guid-c37488c8"
        family = "sheetrat"
        hash = "14cc8ec657b13f73c598db2e7516238a41900bb20af0f5f498688f0c4bfe7f67"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-c37488c8.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "$4a2f8fb6-1077-469a-9246-736e6afe8da1" ascii
        $s4 = "ES_DISPLAY_REQUIRED" ascii
        $s5 = "ES_SYSTEM_REQUIRED" ascii
        $s6 = "<PatchMem>b__0" ascii
        $s7 = "ES_CONTINUOUS" ascii
        $s8 = "ObjectQuery" ascii
        $s9 = "Copyright " ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1758144 and 8 of them
}
