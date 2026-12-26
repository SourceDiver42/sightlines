rule Sightlines_tlsh_d89a97e8_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-d89a97e8"
        date = "2026-12-04"
        campaign = "tlsh-d89a97e8"
        family = ""
        hash = "0a616a3b22f0ec2e8c1ccf6e42ff6acc6f91dbd2cfa5274f0b230d04f1363d5c"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-d89a97e8.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "KSystem.Diagnostics.Process+<<WaitForExitAsync>g__WaitUntilOutputEOF|186_1>d" ascii
        $s1 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s2 = "3System.Diagnostics.Process+<WaitForExitAsync>d__186" ascii
        $s3 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s4 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s5 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s6 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s7 = "1Invalid performance counter data with type '{0}'." ascii
        $s8 = "/_/src/runtime/artifacts/obj/System.Diagnostics.Process/Release/net10.0-windows/System.Diagnostics.P" ascii
        $s9 = "<GetProcessHandlePairs>g__SafeGetHandle|273_0" ascii
        $s10 = "<CreateNewProcessGroup>k__BackingField" ascii
        $s11 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
