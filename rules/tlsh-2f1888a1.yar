rule Sightlines_tlsh_2f1888a1_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2f1888a1"
        date = "2026-12-04"
        campaign = "tlsh-2f1888a1"
        family = ""
        hash = "32c9035d0d0425ac81823e0dcf390da9873af970d0c2856f584ac2470d806550"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2f1888a1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s1 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s2 = "/_/src/runtime/artifacts/obj/System.Transactions/Release/net10.0-windows/System.Transactions.pdb" ascii
        $s3 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s4 = "Microsoft Code Signing PCA 20240" ascii
        $s5 = ".NETCoreApp,Version=v10.0" ascii
        $s6 = "IsAotCompatible" ascii
        $s7 = "360322221304Z0W1" ascii
        $s8 = "240808205418Z" ascii
        $s9 = ".NET 10.0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 10 of them
}
