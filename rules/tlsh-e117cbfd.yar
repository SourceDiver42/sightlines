rule Sightlines_tlsh_e117cbfd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-e117cbfd"
        date = "2026-12-04"
        campaign = "tlsh-e117cbfd"
        family = ""
        hash = "6fe5848bafd502672fd206e4208b64e1aca84627427e131e33167b0795309207"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-e117cbfd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "/_/src/runtime/artifacts/obj/System.Security.Cryptography.X509Certificates/Release/net10.0-windows/S" ascii
        $s1 = "ystem.Security.Cryptography.X509Certificates.pdb" ascii
        $s2 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s3 = ".NETCoreApp,Version=v10.0" ascii
        $s4 = "IsAotCompatible" ascii
        $s5 = ".NET 10.0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 6 of them
}
