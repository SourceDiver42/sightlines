rule Sightlines_tlsh_f71f71ae_acrstealer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-f71f71ae"
        date = "2026-12-03"
        campaign = "tlsh-f71f71ae"
        family = "acrstealer"
        hash = "673b6b018fce27227b376310b2db81f18fdcf3f417b1918feaa0bb685a7a0368"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-f71f71ae.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <description>Realtek HD Audio Background Service</description>" ascii
        $s1 = " Realtek Semiconductor Corp.. All rights reserved." wide
        $s2 = "      name=\"Realtek.Audio.RtkAudioService\"" ascii
        $s3 = "        <requestedExecutionLevel level=\"asInvoker\"/>" ascii
        $s4 = "Realtek High Definition Audio Driver" wide
        $s5 = "Windows Driver Model Compatibility" ascii
        $s6 = "      processorArchitecture=\"x86\"/>" ascii
        $s7 = "Default device: Speakers (Realtek)" ascii
        $s8 = "True Peak Estimation Oversampling" ascii
        $s9 = "Microphone Boost Level Adjustment" ascii
        $s10 = "Loading configuration from registry" ascii
        $s11 = "Digital to Analog Converter Offset" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1453056 and 12 of them
}
