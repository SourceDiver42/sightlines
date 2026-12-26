rule Sightlines_tlsh_f6164825_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f6164825"
        date = "2026-12-04"
        campaign = "tlsh-f6164825"
        family = ""
        hash = "22a80405468bf2060942deadb320c366c439983a9672b847f51d586efa7d4d60"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f6164825.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s1 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s2 = "/_/src/runtime/artifacts/obj/System.Drawing/Release/net10.0-windows/System.Drawing.pdb" ascii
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
