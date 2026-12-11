rule Sightlines_tlsh_6e9fa457_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-6e9fa457"
        date = "2026-12-04"
        campaign = "tlsh-6e9fa457"
        family = ""
        hash = "0b47479c27b050e90cc0c232561781f71a85df75686758eff459890e73045d81"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-6e9fa457.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s1 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s2 = "/_/src/runtime/artifacts/obj/System.ComponentModel.DataAnnotations/Release/net10.0-windows/System.Co" ascii
        $s3 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s4 = "Microsoft Code Signing PCA 20240" ascii
        $s5 = "mponentModel.DataAnnotations.pdb" ascii
        $s6 = ".NETCoreApp,Version=v10.0" ascii
        $s7 = "IsAotCompatible" ascii
        $s8 = "360322221304Z0W1" ascii
        $s9 = "240808205418Z" ascii
        $s10 = ".NET 10.0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 11 of them
}
