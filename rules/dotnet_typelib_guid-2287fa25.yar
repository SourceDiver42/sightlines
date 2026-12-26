rule Sightlines_dotnet_typelib_guid_2287fa25_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-2287fa25"
        date = "2026-12-10"
        campaign = "dotnet_typelib_guid-2287fa25"
        family = ""
        hash = "60bdee938635f42ec81f396de80e99f7bbbe69d6af4d60c265adaab3d1c90ced"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-2287fa25.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "F3B18921554AFB9072B5B0AEE618FEE8904FBAAF237AFE2CDD1A38E3038415E7" ascii
        $s1 = "$B7D9F8A6-5C4E-4A3D-9F2C-8B1A7E6D5F4C" ascii
        $s2 = "AutoScaleMode" ascii
        $s3 = "Kingsoft.dll" ascii
        $s4 = "FileDialog" ascii
        $s5 = "v2.0.50727" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 6 of them
}
