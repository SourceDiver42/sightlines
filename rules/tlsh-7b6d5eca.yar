rule Sightlines_tlsh_7b6d5eca_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7b6d5eca"
        date = "2026-12-04"
        campaign = "tlsh-7b6d5eca"
        family = ""
        hash = "422f93053057449c08daa91b49f2eb7503fa4ccc1462ef5556cfe0e1fa5b0003"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7b6d5eca.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s1 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s2 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s3 = "Microsoft Code Signing PCA 20240" ascii
        $s4 = ".NETCoreApp,Version=v10.0" ascii
        $s5 = "FloatRoundingMode" ascii
        $s6 = "IsAotCompatible" ascii
        $s7 = "SvePrefetchType" ascii
        $s8 = "SveMaskPattern" ascii
        $s9 = "360322221304Z0W1" ascii
        $s10 = "AvxVnniInt16" ascii
        $s11 = "Avx512Vbmi2" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
