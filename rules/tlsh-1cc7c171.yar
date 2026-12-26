rule Sightlines_tlsh_1cc7c171_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1cc7c171"
        date = "2026-12-09"
        campaign = "tlsh-1cc7c171"
        family = "mirai"
        hash = "1ce3f697aafa4ecc80b2405b078b5df1dc12a40e1a6cff6d63c85f375a396c7d"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1cc7c171.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "USER-AGENT: Google Chrome/60.0.3112.90 Windows" ascii
        $s1 = "ST: urn:dial-multiscreen-org:service:dial:1" ascii
        $s2 = "/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A/x38/xFJ/x93/xID/x9A" ascii
        $s3 = "SNQUERY: 127.0.0.1:AAAAAA:xsvr" ascii
        $s4 = "HOST: 255.255.255.255:1900" ascii
        $s5 = "qVcVf(@Vg= Vhm#Vi}&Vj" ascii
        $s6 = "MAN: \"ssdp:discover\"" ascii
        $s7 = "M-SEARCH * HTTP/1.1" ascii
        $s8 = "service:service-agent" ascii
        $s9 = "/tmp/condinetwork" ascii
        $s10 = "qQSRVSWTXUYVZW[" ascii
        $s11 = "dWLuG@rPMFWAVQ" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
