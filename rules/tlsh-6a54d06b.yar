rule Sightlines_tlsh_6a54d06b_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-6a54d06b"
        date = "2026-12-04"
        campaign = "tlsh-6a54d06b"
        family = ""
        hash = "00fcb56efba898ec0ddbba14cd7e618486c0e5b09467995d4205bda24184fb9e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-6a54d06b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"false\"" ascii
        $s1 = "<NormalizeActivitySourceSpecsList>g__LogIgnoredSpecRule|9_0" ascii
        $s2 = "      <method signature=\"System.Boolean GetUsingResourceKeysSwitchValue()\" body=\"stub\" value=\"true\" " ascii
        $s3 = "      <method signature=\"System.Boolean UsingResourceKeys()\" body=\"stub\" value=\"false\" />" ascii
        $s4 = "System.Diagnostics.Tracing.EventKeywords, System.Diagnostics.Tracing, Version=10.0.0.0, Culture=neut" ascii
        $s5 = "System.Diagnostics.Tracing.EventActivityOptions, System.Diagnostics.Tracing, Version=10.0.0.0, Cultu" ascii
        $s6 = "JSystem.Diagnostics.Metrics.RuntimeMetrics+<GetGarbageCollectionCounts>d__8" ascii
        $s7 = "=System.Diagnostics.Metrics.RuntimeMetrics+<GetHeapSizes>d__10" ascii
        $s8 = "DiagnosticSource: Ignoring filterAndPayloadSpec '[AS]" wide
        $s9 = ":System.Diagnostics.Metrics.RuntimeMetrics+<GetCpuTime>d__9" ascii
        $s10 = ";System.Diagnostics.Activity+<<get_Baggage>g__Iterate|91_0>d" ascii
        $s11 = "ESystem.Diagnostics.Metrics.RuntimeMetrics+<GetHeapFragmentation>d__11" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
