rule Sightlines_host_d518da4e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-d518da4e"
        date = "2026-12-09"
        campaign = "host-d518da4e"
        family = ""
        hash = "1c8e3690a4ebe15c9749a2734549c66191c2c25ae6efb89fbe56b7c232bbaca2"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-d518da4e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Required key not available" ascii
        $s1 = "Key was rejected by service" ascii
        $s2 = "Connection: keep-alive" ascii
        $s3 = "clang version 22.1.8" ascii
        $s4 = "Key has been revoked" ascii
        $s5 = "Linker: LLD 22.1.8" ascii
        $s6 = "Key has expired" ascii
        $s7 = ".comment" ascii
        $s8 = "TCPPLAIN" ascii
        $s9 = "UDPPLAIN" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 8 of them
}
