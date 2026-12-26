rule Sightlines_tlsh_7eb689de_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7eb689de"
        date = "2026-12-22"
        campaign = "tlsh-7eb689de"
        family = ""
        hash = "22a26d6e2aa684659c357511d5799cb9005a1d6da965baf50fee5cf743a390ba"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7eb689de.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "api-ms-win-core-winrt-error-l1-1-0.dll" ascii
        $s1 = "api-ms-win-crt-private-l1-1-0.dll" ascii
        $s2 = "MFCreateSourceReaderFromMediaSource" ascii
        $s3 = "SetupDiGetClassDevsW" ascii
        $s4 = "MFEnumDeviceSources" ascii
        $s5 = "CreateDXGIFactory1" ascii
        $s6 = "RoOriginateErrorW" ascii
        $s7 = "nX*:K)z$yc^J6S" ascii
        $s8 = "mfreadwrite.dll" ascii
        $s9 = "PCtO+Vl^X.Q%E" ascii
        $s10 = "k%L.yJ\"2.lFMX" ascii
        $s11 = "'7t6<0q3sWOp" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5111808 and 12 of them
}
