rule Sightlines_tlsh_b7f00a75_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b7f00a75"
        date = "2026-12-04"
        campaign = "tlsh-b7f00a75"
        family = ""
        hash = "347900ebbba53a24797599363bf10070580fc970a9a6ce8d84dc95f416febfea"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b7f00a75.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s1 = ".NETCoreApp,Version=v10.0" ascii
        $s2 = "IsAotCompatible" ascii
        $s3 = "zation.Xml.pdb" ascii
        $s4 = ".NET 10.0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 5 of them
}
