rule Sightlines_tlsh_cd8f8163_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-cd8f8163"
        date = "2026-12-04"
        campaign = "tlsh-cd8f8163"
        family = ""
        hash = "00dcf6500d5a0796ec5878e5cff60f15bba20bae3c6d574e0a194e4c2089839c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-cd8f8163.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s1 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s2 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s3 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s4 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s5 = "/_/src/runtime/artifacts/obj/System.Collections.Concurrent/Release/net10.0/System.Collections.Concur" ascii
        $s6 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s7 = "get_InvalidOperation_IncompatibleComparer" ascii
        $s8 = "CThe collection's comparer does not support the requested operation." ascii
        $s9 = "9Dynamic partitions are not supported by this partitioner.o" ascii
        $s10 = "Microsoft Code Signing PCA 20240" ascii
        $s11 = "IAlternateEqualityComparer`2" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
