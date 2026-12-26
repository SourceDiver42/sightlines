rule Sightlines_tlsh_2213b8b0_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2213b8b0"
        date = "2026-12-10"
        campaign = "tlsh-2213b8b0"
        family = ""
        hash = "045721c2370b76925431cb7faed9b392debfc6416315338e559a61a44a08ad5d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2213b8b0.json"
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
        uint16(0) == 0x5A4D and filesize < 1480704 and 12 of them
}
