rule Sightlines_signer_cert_sha1_9701b0fa_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-9701b0fa"
        date = "2026-12-02"
        campaign = "signer_cert_sha1-9701b0fa"
        family = ""
        hash = "32e4147aa8dd1c970d7c7836473991fb714f5bd9617c8e3eb8d0c09d7abefae5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-9701b0fa.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "270624000000Z0`1" ascii
        $s1 = "280128120000Z0R1" ascii
        $s2 = "160524000000Z" ascii
        $s3 = "110413100000Z" ascii
        $s4 = "Root CA1" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 6033072 and 5 of them
}
