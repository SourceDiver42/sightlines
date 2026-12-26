rule Sightlines_tlsh_27a2b24d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-27a2b24d"
        date = "2026-12-04"
        campaign = "tlsh-27a2b24d"
        family = ""
        hash = "acf3de0f2562fc05d70627944453443b1a9396a1d0a6ed598beeac35ca266057"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-27a2b24d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s1 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s2 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s3 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s4 = "sourceKeys\" featurevalue=\"false\">" ascii
        $s5 = "Serialization.Primitives.pdb" ascii
        $s6 = ".NETCoreApp,Version=v10.0" ascii
        $s7 = "IsAotCompatible" ascii
        $s8 = ".NET 10.0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 9 of them
}
