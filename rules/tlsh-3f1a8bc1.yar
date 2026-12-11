rule Sightlines_tlsh_3f1a8bc1_meterpreter
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-3f1a8bc1"
        date = "2026-12-07"
        campaign = "tlsh-3f1a8bc1"
        family = "meterpreter"
        hash = "62535b50b73dec8501a2d7d92a0ac3244b57de36faac766555a833b065d1cb7b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-3f1a8bc1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = " deflate 1.0.4 Copyright 1995-1996 Jean-loup Gailly " ascii
        $s1 = " inflate 1.0.4 Copyright 1995-1996 Mark Adler " ascii
        $s2 = "oversubscribed dynamic bit lengths tree" ascii
        $s3 = "- inconsistent onexit begin-end variables" wide
        $s4 = "incomplete dynamic bit lengths tree" ascii
        $s5 = "oversubscribed literal/length tree" ascii
        $s6 = "WaitForThreadpoolTimerCallbacks" ascii
        $s7 = "GetFileInformationByHandleExW" ascii
        $s8 = "NtQueryInformationWorkerFactory" ascii
        $s9 = "empty distance tree with lengths" ascii
        $s10 = "NtSetInformationWorkerFactory" ascii
        $s11 = "SetFileInformationByHandleW" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
