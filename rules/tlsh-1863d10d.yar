rule Sightlines_tlsh_1863d10d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1863d10d"
        date = "2026-12-04"
        campaign = "tlsh-1863d10d"
        family = ""
        hash = "7bbeba9120a3ece73bd39fa2539750695f37815c8c6411c190cd20d3493bfdca"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1863d10d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "HSystem.Net.Dns+<<GetAddrInfoWithTelemetryAsync>g__CompleteAsync|35_0>d`1" ascii
        $s1 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s2 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s3 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s4 = "System.Diagnostics.Tracing.EventKeywords, System.Diagnostics.Tracing, Version=10.0.0.0, Culture=neut" ascii
        $s5 = "System.Collections.Generic.IReadOnlyList<T>.this[]" ascii
        $s6 = "/_/src/runtime/artifacts/obj/System.Net.NameResolution/Release/net10.0-windows/System.Net.NameResolu" ascii
        $s7 = "System.Collections.Generic.IList<T>.this[]" ascii
        $s8 = "Experimental.System.Net.NameResolution.DnsLookup" wide
        $s9 = "<GetHostEntryOrAddressesCoreAsync>b__34_1" ascii
        $s10 = "<GetHostEntryOrAddressesCoreAsync>b__34_0" ascii
        $s11 = "EThe size of {0} is too long. It cannot be longer than {1} characters.c" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
