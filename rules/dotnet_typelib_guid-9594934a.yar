rule Sightlines_dotnet_typelib_guid_9594934a_asyncrat
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign dotnet_typelib_guid-9594934a"
        date = "2026-12-20"
        campaign = "dotnet_typelib_guid-9594934a"
        family = "asyncrat"
        hash = "4f2ed63257bdc650b2c276058e4d3b97cd3ed8b84abef5db8b18cb5ef28f8e15"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/dotnet_typelib_guid-9594934a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "+NAudio.Dmo.MediaObject+<GetInputTypes>d__11" ascii
        $s1 = ",NAudio.Dmo.MediaObject+<GetOutputTypes>d__12" ascii
        $s2 = "System.Collections.Generic.IEnumerator<NAudio.Dmo.DmoMediaType>.get_Current" ascii
        $s3 = ":NAudio.CoreAudioApi.MMDeviceCollection+<GetEnumerator>d__6" ascii
        $s4 = "System.Collections.Generic.IEnumerable<NAudio.Dmo.DmoMediaType>.GetEnumerator" ascii
        $s5 = "System.Collections.Generic.IEnumerator<NAudio.CoreAudioApi.MMDevice>.get_Current" ascii
        $s6 = "System.Collections.Generic.IEnumerator<NAudio.MediaFoundation.IMFActivate>.get_Current" ascii
        $s7 = "Size: {0}, Alignment {1}, MaxLookahead {2}" wide
        $s8 = "System.Collections.Generic.IEnumerator<NAudio.Dmo.DmoMediaType>.Current" ascii
        $s9 = "System.Collections.Generic.IEnumerable<NAudio.MediaFoundation.IMFActivate>.GetEnumerator" ascii
        $s10 = "SetAllVolumes MUST be supplied with a volume level for ALL channels. The AudioStream has {0} channel" wide
        $s11 = "System.Collections.Generic.IEnumerator<NAudio.CoreAudioApi.MMDevice>.Current" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 3187712 and 12 of them
}
