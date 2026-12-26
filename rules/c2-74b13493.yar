rule Sightlines_c2_74b13493_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign c2-74b13493"
        date = "2026-12-09"
        campaign = "c2-74b13493"
        family = "mirai"
        hash = "1ce3f697aafa4ecc80b2405b078b5df1dc12a40e1a6cff6d63c85f375a396c7d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/c2-74b13493.json"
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
        uint32(0) == 0x464C457F and filesize < 1048576 and 11 of them
}
