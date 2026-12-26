rule Sightlines_tlsh_12a29849_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-12a29849"
        date = "2026-12-09"
        campaign = "tlsh-12a29849"
        family = "mirai"
        hash = "11e690422fa9c3d915a23ac09c90bac35a87cdeb0235b493f5dfc556c965a34f"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-12a29849.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Required key not available" ascii
        $s1 = "Key was rejected by service" ascii
        $s2 = "Connection: keep-alive" ascii
        $s3 = "__kernel_clock_gettime" ascii
        $s4 = "Key has been revoked" ascii
        $s5 = "Key has expired" ascii
        $s6 = ".relro_padding" ascii
        $s7 = "LINUX_2.6.39" ascii
        $s8 = "ju8iF@9jju8(" ascii
        $s9 = ".comment" ascii
        $s10 = "/var/tmp" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 11 of them
}
