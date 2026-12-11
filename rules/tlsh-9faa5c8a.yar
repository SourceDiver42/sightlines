rule Sightlines_tlsh_9faa5c8a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-9faa5c8a"
        date = "2026-12-04"
        campaign = "tlsh-9faa5c8a"
        family = ""
        hash = "17585b32ca91bac8ccff2ef1c6ddf62ee9ea5efc552928c3a9d1b868394246e9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-9faa5c8a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s1 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s2 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s3 = "UrlFormat\"https://aka.ms/dotnet-warnings/{0}!" ascii
        $s4 = "/_/src/runtime/artifacts/obj/System.Drawing.Primitives/Release/net10.0-windows/System.Drawing.Primit" ascii
        $s5 = "<SystemParametersInfoW>g____PInvoke|5_0" ascii
        $s6 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s7 = "__StaticArrayInitTypeSize=136_Align=4" ascii
        $s8 = "CE6C7F8F7D6AF02AE5461B8F0987AC8FD96510CC9972F0734363FFF6087977034" ascii
        $s9 = ".NETCoreApp,Version=v10.0" ascii
        $s10 = "GetAlternateSystemColorArgb" ascii
        $s11 = "get_UseAlternativeColorSet" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
