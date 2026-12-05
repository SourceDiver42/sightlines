rule Sightlines_tlsh_e56d0819_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e56d0819"
        date = "2026-12-04"
        campaign = "tlsh-e56d0819"
        family = ""
        hash = "2acb1faf01e3061bbf84cf60b4de8116a821084d480e568fcbf337cddad44946"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e56d0819.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s1 = ".NETCoreApp,Version=v10.0" ascii
        $s2 = "IsAotCompatible" ascii
        $s3 = "ProcessCpuUsage" ascii
        $s4 = ".NET 10.0" ascii
        $s5 = "ions.pdb" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 6 of them
}
