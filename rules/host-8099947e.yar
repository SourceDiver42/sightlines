rule Sightlines_host_8099947e_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-8099947e"
        date = "2026-12-23"
        campaign = "host-8099947e"
        family = "mirai"
        hash = "23649d37da0129b06c9dfe0963d2f544b40d69c7439fa2a699306a45d01bbc9b"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-8099947e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Ubuntu clang version 20.1.8 (2ubuntu8)" ascii
        $s1 = "mirai: attack type=%u dur=%u targets=%u flags=%u" ascii
        $s2 = "mirai: thread start type=%u dur=%u" ascii
        $s3 = "mirai: connected to cnc, id=%s" ascii
        $s4 = "Required key not available" ascii
        $s5 = "Linker: Ubuntu LLD 20.1.8" ascii
        $s6 = "Key was rejected by service" ascii
        $s7 = "mirai: probe sent=%d" ascii
        $s8 = "Key has been revoked" ascii
        $s9 = "Key has expired" ascii
        $s10 = "MIRAI_CNC" ascii
        $s11 = ".comment" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 6 of them
}
