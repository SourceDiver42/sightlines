rule Sightlines_dotnet_typelib_guid_978bc59f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-978bc59f"
        date = "2026-12-10"
        campaign = "dotnet_typelib_guid-978bc59f"
        family = ""
        hash = "3eab1550432d1736f70fdf7cf80c89bbf56a56c8982c48dfa89673b0a7bd8c09"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-978bc59f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "$622281ed-4093-47bd-b203-ffc09e73e021" ascii
        $s1 = " LogicNP Software 2009" ascii
        $s2 = "ResourceAssembly.dll" wide
        $s3 = "\"Copyright " ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 4 of them
}
