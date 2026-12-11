rule Sightlines_tlsh_e06de1c6_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e06de1c6"
        date = "2026-12-04"
        campaign = "tlsh-e06de1c6"
        family = ""
        hash = "0ffc38c087054451077a66e4c7f3c5b35869ef7911b5cc1598e7939ef3879a07"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e06de1c6.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s1 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s2 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s3 = "/_/src/runtime/artifacts/obj/System.IO.FileSystem.Watcher/Release/net10.0-windows/System.IO.FileSyst" ascii
        $s4 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s5 = "#Access to the path '{0}' is denied.l" ascii
        $s6 = "<BufferByteLength>k__BackingField" ascii
        $s7 = "<StartRaisingEvents>b__84_0" ascii
        $s8 = ".NETCoreApp,Version=v10.0" ascii
        $s9 = " $(,048<@DHLPTX\\`dhlpt" ascii
        $s10 = "InlineArrayAsReadOnlySpan" ascii
        $s11 = " featurevalue=\"false\">" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
