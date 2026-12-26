rule Sightlines_tlsh_201ef229_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-201ef229"
        date = "2026-12-09"
        campaign = "tlsh-201ef229"
        family = "mirai"
        hash = "b682f73d6e52ba7a8e00b31b936dbcf2743ac47316e580ceeaae82a1d5be8568"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-201ef229.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" ascii
        $s1 = "The CRL is signed with an unacceptable key (eg bad curve, RSA too short)." ascii
        $s2 = "The CRL is signed with an unacceptable PK alg (eg RSA vs ECDSA)." ascii
        $s3 = "The certificate is signed with an unacceptable PK alg (eg RSA vs ECDSA)." ascii
        $s4 = "The certificate is signed with an unacceptable key (eg bad curve, RSA too short)." ascii
        $s5 = "GCC: (GNU) 3.3.2 20031005 (Debian prerelease)" ascii
        $s6 = "Wi-SUN Alliance Field Area Network (FAN)" ascii
        $s7 = "{\"operation\":\"set_wifi_client\",\"macaddr\":\"%s\"}" ascii
        $s8 = "Other reason (can be used by verify callback)" ascii
        $s9 = "TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256" ascii
        $s10 = "cs e traffice exp masterres masterexp masterext binderres binderderivedTLS 1.3, client CertificateVe" ascii
        $s11 = "The certificate has been revoked (is on a CRL)" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1664720 and 12 of them
}
