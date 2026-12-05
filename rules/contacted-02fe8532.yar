rule Sightlines_contacted_02fe8532_efimer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-02fe8532"
        date = "2026-12-03"
        campaign = "contacted-02fe8532"
        family = "efimer"
        hash = "27fec664e3ec2520f2ffc3e37f8d950527f9e88aec2e1d53f315f4852f24c617"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-02fe8532.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  <assemblyIdentity version=\"1.0.0.0\" name=\"MyApplication.app\"/>" ascii
        $s1 = "      <requestedPrivileges xmlns=\"urn:schemas-microsoft-com:asm.v3\">" ascii
        $s2 = "  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v2\">" ascii
        $s3 = "Confuser.Core 1.6.0+447341964f" ascii
        $s4 = "ConfusedByAttribute" ascii
        $s5 = "NumBitLevels" ascii
        $s6 = "numBitLevels" ascii
        $s7 = "numTotalBits" ascii
        $s8 = "numPosStates" ascii
        $s9 = "numPrevBits" ascii
        $s10 = "rangeDecoder" ascii
        $s11 = "numPosBits" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 2049024 and 12 of them
}
