rule Sightlines_tlsh_f7dbe9cf_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f7dbe9cf"
        date = "2026-12-04"
        campaign = "tlsh-f7dbe9cf"
        family = ""
        hash = "0d32e472ebcf3df90731a8e0c0f2556d54a0dbc6b793ac2a6a252a4da65a31c2"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f7dbe9cf.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/_/src/runtime/artifacts/obj/System.Security.Cryptography.Algorithms/Release/net10.0-windows/System." ascii
        $s1 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s2 = "Security.Cryptography.Algorithms.pdb" ascii
        $s3 = ".NETCoreApp,Version=v10.0" ascii
        $s4 = "IsAotCompatible" ascii
        $s5 = ".NET 10.0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 6 of them
}
