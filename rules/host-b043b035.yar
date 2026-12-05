rule Sightlines_host_b043b035_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign host-b043b035"
        date = "2026-12-04"
        campaign = "host-b043b035"
        family = ""
        hash = "2a9c3b994efe5858926d892ab3bcfe8fe25acdaaf91d1ae219e03f8077a183f9"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/host-b043b035.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "usage: %s [-cnc host:port]  default=%s" ascii
        $s1 = "Required key not available" ascii
        $s2 = "Key was rejected by service" ascii
        $s3 = "Connection: keep-alive" ascii
        $s4 = "REGISTER linux %s %d" ascii
        $s5 = "Key has been revoked" ascii
        $s6 = "GET /%08x HTTP/1.1" ascii
        $s7 = "Key has expired" ascii
        $s8 = "%31s %255s %15s %d" ascii
        $s9 = ".relro_padding" ascii
        $s10 = "bad cnc: %s" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 10 of them
}
