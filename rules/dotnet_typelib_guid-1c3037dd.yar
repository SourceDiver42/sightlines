rule Sightlines_dotnet_typelib_guid_1c3037dd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-1c3037dd"
        date = "2026-12-09"
        campaign = "dotnet_typelib_guid-1c3037dd"
        family = ""
        hash = "030d53b7434540617c3776eed321f58033b61065dcc95ceefe0e51d8ee934698"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-1c3037dd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Sangtae: BI-RO MANGCHIM (Rain Quenched Cinder!)" wide
        $s1 = "XSD Geomjeung Seong-gong: HebrideanKelpSchema.xsd gyuk-gyuk-e wanjeonhi bu-hab ham." wide
        $s2 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s3 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s4 = "IsReady (Gama Tu-ip Junbi): Deol Ma-reum (Need Drying)" wide
        $s5 = "3Hebridean Kelp Burning NetFramework 4.5 Application" ascii
        $s6 = "XSD Geomjeung Sil-pae: HebrideanKelpSchema.xsd mun-seo-reul chat-eul su eop-seumnida." wide
        $s7 = "Feed: Imsi geonjo haejo 2.0 ton to-ip (Yungyung ak-hwa bangji)." wide
        $s8 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s9 = "IsReady (Gama Tu-ip Junbi): An-doem (No)" wide
        $s10 = "Rake (Galquijil): Clive soe-galqui-ro yungyung-mul hwi-jeo-eum (Hoe-su: " wide
        $s11 = "IsReady (Gama Tu-ip Junbi): Junbi Wallyo (Ready!)" wide
    condition:
        uint16(0) == 0x5A4D and filesize < 5179392 and 12 of them
}
