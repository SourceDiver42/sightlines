rule Sightlines_contacted_5a1c12ca_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign contacted-5a1c12ca"
        date = "2026-12-20"
        campaign = "contacted-5a1c12ca"
        family = ""
        hash = "28d236dab1352e46925c2f4a7fa6898ef7011f8e434807616399417be29a48c9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/contacted-5a1c12ca.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "LFiIpNzokNSgPBh8kNjYoNg8gNmA2KDc3HCEqNg8WGygfHw8CMyghDyYiICAkISc=" ascii
        $s1 = "SELECT * FROM __InstanceCreationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LogonSession' AND Ta" ascii
        $s2 = ".?AV<lambda_2>@?1??WinMain@@YGHPAUHINSTANCE__@@0PADH@Z@" ascii
        $s3 = "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" ascii
        $s4 = "FiIpNzokNSgPBh8kNjYoNg8gNiYpHB8oDxYbKB8fDwIzKCEPJiIgICQhJw==" ascii
        $s5 = "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0" ascii
        $s6 = "      <Repetition><Interval>PT30M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition" ascii
        $s7 = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>" ascii
        $s8 = "    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>" ascii
        $s9 = "SELECT * FROM __FilterToConsumerBinding" wide
        $s10 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" ascii
        $s11 = "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 12 of them
}
