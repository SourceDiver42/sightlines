rule Sightlines_signer_cert_sha1_1bb818ef_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-1bb818ef"
        date = "2026-12-11"
        campaign = "signer_cert_sha1-1bb818ef"
        family = ""
        hash = "b27c21874723d4b35e55fcbd69b1ddb7c1046f503e6723e6ceff415b2d853627"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-1bb818ef.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "%Microsoft Windows Production PCA 20110" ascii
        $s1 = "Microsoft Corporation1.0," ascii
        $s2 = "371104235959Z0c1" ascii
        $s3 = "380114235959Z0i1" ascii
        $s4 = "240326143548Z" ascii
        $s5 = "391231235959Z0" ascii
        $s6 = "260805000000Z" ascii
        $s7 = "250507000000Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1048576 and 8 of them
}
