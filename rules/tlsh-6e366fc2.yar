rule Sightlines_tlsh_6e366fc2_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-6e366fc2"
        date = "2026-12-08"
        campaign = "tlsh-6e366fc2"
        family = "mirai"
        hash = "170697c480f713006c0fe0ca6e28508ff56e15afbfe7a93eea78c9eac8bca7f0"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-6e366fc2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "USER-AGENT: Google Chrome/60.0.3112.90 Windows" ascii
        $s1 = "ST: urn:dial-multiscreen-org:service:dial:1" ascii
        $s2 = "/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A" ascii
        $s3 = "SNQUERY: 127.0.0.1:AAAAAA:xsvr" ascii
        $s4 = "HOST: 255.255.255.255:1900" ascii
        $s5 = "MAN: \"ssdp:discover\"" ascii
        $s6 = "M-SEARCH * HTTP/1.1" ascii
        $s7 = "service:service-agent" ascii
        $s8 = "/tmp/condinetwork" ascii
        $s9 = "dWLuG@rPMFWAVQ" ascii
        $s10 = "/proc/%s/status" ascii
        $s11 = "/bin/watchdog" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
