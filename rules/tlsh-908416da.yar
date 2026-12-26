rule Sightlines_tlsh_908416da_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-908416da"
        date = "2026-12-06"
        campaign = "tlsh-908416da"
        family = ""
        hash = "39664308aefbf8e56c48408cdc686b0626ca8f3628315419f0aab8fc5cea5ebc"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-908416da.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide
        $s1 = "10.0.26100.9278 (WinBuild.160101.0800)" wide
        $s2 = "ShutdownLockAppHostServer" ascii
        $s3 = "LockHostingFramework.dll" wide
        $s4 = "lockhostingframework.dll" ascii
        $s5 = "StartLockAppHostServer" ascii
        $s6 = "Global\\EdgeUninstall_" ascii
        $s7 = "L3NlcnZpY2UvZWN0aXZl" ascii
        $s8 = "1?(4?6iht>66" ascii
        $s9 = "@SUVWAVHcA" ascii
        $s10 = "D$ H3L$ H3" ascii
        $s11 = "5562?6*ih" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
