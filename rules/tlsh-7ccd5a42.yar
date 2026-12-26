rule Sightlines_tlsh_7ccd5a42_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7ccd5a42"
        date = "2026-12-04"
        campaign = "tlsh-7ccd5a42"
        family = ""
        hash = "0326faaae1cc3dc8f8e47337df7cad81cb844e5e5988e24e405e2316edea040f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7ccd5a42.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "&%'&(%)%,+-+.+0/10203/4/5/65768/9/:/;/</=/>/@?CBDBIHJHKHONPNRQTSUSVSWVZY[Y\\Y]Ya`b`lkpoqpsrtrutzy{y|{" wide
        $s1 = "JSystem.Collections.Immutable.ImmutableDictionary`2+Builder+<get_Keys>d__17" ascii
        $s2 = "LSystem.Collections.Immutable.ImmutableDictionary`2+Builder+<get_Values>d__21" ascii
        $s3 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s4 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s5 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s6 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s7 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s8 = "GSystem.Collections.Frozen.DenseIntegralFrozenDictionary+DebuggerProxy`3" ascii
        $s9 = "/_/src/runtime/artifacts/obj/System.Collections.Immutable/Release/net10.0/System.Collections.Immutab" ascii
        $s10 = "<System.Collections.ICollection.SyncRoot>k__BackingField" ascii
        $s11 = "RepositoryUrl https://github.com/dotnet/dotnet" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1953440 and 12 of them
}
