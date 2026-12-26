rule Sightlines_tlsh_b10564fd_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b10564fd"
        date = "2026-12-04"
        campaign = "tlsh-b10564fd"
        family = ""
        hash = "07dedb131e9d8707a8025669f2b394ce512be868817fd47bc107dc9e8e4645d3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b10564fd.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s1 = "Ohttp://www.microsoft.com/pkiops/crl/Microsoft%20Code%20Signing%20PCA%202024.crl0m" ascii
        $s2 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s3 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s4 = "Qhttp://www.microsoft.com/pkiops/certs/Microsoft%20Code%20Signing%20PCA%202024.crt0" ascii
        $s5 = "System.Collections.Generic.IReadOnlyList<System.Collections.Generic.KeyValuePair<TKey,TValue>>.get_I" ascii
        $s6 = "System.Collections.Generic.IList<System.Collections.Generic.KeyValuePair<TKey,TValue>>.IndexOf" ascii
        $s7 = "System.Collections.Generic.IReadOnlyList<System.Collections.Generic.KeyValuePair<TKey,TValue>>.Item" ascii
        $s8 = "System.Collections.Generic.IList<TValue>.IndexOf" ascii
        $s9 = "System.Collections.Generic.IReadOnlyList<TValue>.get_Item" ascii
        $s10 = "System.Collections.Generic.IList<System.Collections.Generic.KeyValuePair<TKey,TValue>>.get_Item" ascii
        $s11 = "System.Collections.Generic.IReadOnlyList<TKey>.get_Item" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
