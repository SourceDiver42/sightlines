rule Sightlines_imphash_7e9ad969_tofsee
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-7e9ad969"
        date = "2026-12-24"
        campaign = "imphash-7e9ad969"
        family = "tofsee"
        hash = "655d749e26be0ca394af236780ceb33625df71d0dbca4100737efe6b807b1749"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-7e9ad969.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "----=_NextPart_%03d_%04X_%08.8lX.%08.8lX" ascii
        $s1 = "`2<4@4D4H4L4P4T4X4\\4L5P5T5X5\\5`5d5h5l5p5t5x5|5" ascii
        $s2 = "Error sending command (sent = %d/%d)" ascii
        $s3 = "no locks and using MX is disabled" ascii
        $s4 = "QWERTYUIOPASDFGHJKLZXCVBNM" ascii
        $s5 = "qwertyuiopasdfghjklzxcvbnm" ascii
        $s6 = "Too big smtp respons (%d bytes)" ascii
        $s7 = "RtlExpandEnvironmentStrings_U" ascii
        $s8 = "n%systemroot%\\system32\\cmd.exe" wide
        $s9 = "Too many errors in the block" ascii
        $s10 = "[1i1!2(2/262=2D2K2R2Y2`2g2n2u2|2" ascii
        $s11 = "RegisterServiceCtrlHandlerA" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
