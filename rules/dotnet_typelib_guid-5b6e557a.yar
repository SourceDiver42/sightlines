rule Sightlines_dotnet_typelib_guid_5b6e557a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-5b6e557a"
        date = "2026-12-08"
        campaign = "dotnet_typelib_guid-5b6e557a"
        family = ""
        hash = "50ca7e36fc397c065c67ada1f003d1e28ec4b3251d62e09a2a9a5f27699c83be"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-5b6e557a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "FogCatcher.Properties.Resources.resources" ascii
        $s4 = "$b4e9d2a1-4f3c-4a88-9c1e-7a2d6e8b1001" ascii
        $s5 = "Nets Damaged / Clogged: {0} / {1}" wide
        $s6 = "Collection per m2: {0:N1} L/m2" wide
        $s7 = "<WeaveDensity>k__BackingField" ascii
        $s8 = "Chilean Fog Catcher - Hillside" wide
        $s9 = "69 74 27 6C 6C 20 63 75 72 65 20 79 6F 75 72 20 62 72 61 69 6E 20 72 6F 74 20 66 6F 72 65 76 65 72" wide
        $s10 = "5 76 65 7269 74 27 6C 6C 20 63 75 72 65 20 79 6F 75 72 20 62 72 61 69 6E 20 72 6F 74 20 66 6F 72 65 " wide
        $s11 = "Village Demand Met: {0:0.0}%" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 2084864 and 12 of them
}
