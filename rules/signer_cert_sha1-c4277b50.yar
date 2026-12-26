rule Sightlines_signer_cert_sha1_c4277b50_coinminer
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign signer_cert_sha1-c4277b50"
        date = "2026-12-06"
        campaign = "signer_cert_sha1-c4277b50"
        family = "coinminer"
        hash = "169dd4bee896fa852b244c76c1a9c5213bc6fedfd2b3df5de56cc47354ea0395"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/signer_cert_sha1-c4277b50.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "211202213145Z0t1" ascii
        $s1 = "230012+4630090" ascii
        $s2 = "201215213145Z" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 16824080 and 3 of them
}
