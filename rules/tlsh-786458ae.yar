rule Sightlines_tlsh_786458ae_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-786458ae"
        date = "2026-12-09"
        campaign = "tlsh-786458ae"
        family = "mirai"
        hash = "1db2db50b61b7b5c00ebb32c5f2e4e45c11101840de08807d184baab8b01cb9e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-786458ae.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "USER-AGENT: Google Chrome/60.0.3112.90 Windows" ascii
        $s1 = "ST: urn:dial-multiscreen-org:service:dial:1" ascii
        $s2 = "SNQUERY: 127.0.0.1:AAAAAA:xsvr" ascii
        $s3 = "HOST: 255.255.255.255:1900" ascii
        $s4 = "MAN: \"ssdp:discover\"" ascii
        $s5 = "Unknown error Success" ascii
        $s6 = "M-SEARCH * HTTP/1.1" ascii
        $s7 = "service:service-agent" ascii
        $s8 = "/tmp/condinetwork" ascii
        $s9 = "dWLuG@rPMFWAVQ" ascii
        $s10 = "/proc/%s/status" ascii
        $s11 = "/bin/watchdog" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 5 of them
}
