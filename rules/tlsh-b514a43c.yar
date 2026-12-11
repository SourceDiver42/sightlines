rule Sightlines_tlsh_b514a43c_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-b514a43c"
        date = "2026-12-08"
        campaign = "tlsh-b514a43c"
        family = ""
        hash = "00ef251f6f49eb50f3300585c814910318e7f09864ed373ec4f078d2c1471d0e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-b514a43c.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "UnregisterApplicationRecoveryCallback" ascii
        $s1 = "QueryThreadpoolStackInformation" ascii
        $s2 = "GetVolumeNameForVolumeMountPointW" ascii
        $s3 = "UnregisterBadMemoryNotification" ascii
        $s4 = "GetNamedPipeClientComputerNameW" ascii
        $s5 = ".?AVbad_optional_access@std@@" ascii
        $s6 = "ApplicationRecoveryInProgress" ascii
        $s7 = "InitializeSynchronizationBarrier" ascii
        $s8 = "GetProcessPreferredUILanguages" ascii
        $s9 = "tzgnMrBOka64gl86gDOupTC6w5" wide
        $s10 = "621M3RPrM24HDvS6SbdIFE4ZEm" wide
        $s11 = "GetFileAttributesTransactedW" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
