rule Sightlines_tlsh_c7ba5d08_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c7ba5d08"
        date = "2026-12-04"
        campaign = "tlsh-c7ba5d08"
        family = ""
        hash = "18c4e66a11ddc87ad9783439fe8097658acbc363e637b64ce65ec3574e84b057"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c7ba5d08.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s1 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s2 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s3 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s4 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s5 = "/_/src/runtime/artifacts/obj/System.Private.Xml.Linq/Release/net10.0/System.Private.Xml.Linq.pdb" ascii
        $s6 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
        $s7 = "<DocumentOrderComparer>k__BackingField" ascii
        $s8 = "2This XmlWriter does not support entity references.]" ascii
        $s9 = "<EqualityComparer>k__BackingField" ascii
        $s10 = "Microsoft Code Signing PCA 20240" ascii
        $s11 = ".NETCoreApp,Version=v10.0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
