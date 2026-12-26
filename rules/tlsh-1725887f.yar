rule Sightlines_tlsh_1725887f_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1725887f"
        date = "2026-12-06"
        campaign = "tlsh-1725887f"
        family = ""
        hash = "401ce39314624a526ca32ae5cc43d57e5eb093c4d2361be47042812a6db867e5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1725887f.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "unknown argument '%s' (usage: spiderminer -c <config.json> [-b auto|cpu|cuda|gl] [-t <threads>] [-v]" ascii
        $s1 = "config: unknown 'algo' '%s' (sha256d|scrypt|randomx|kawpow)" ascii
        $s2 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" ascii
        $s3 = "The CRL is signed with an unacceptable key (eg bad curve, RSA too short)." ascii
        $s4 = "The CRL is signed with an unacceptable PK alg (eg RSA vs ECDSA)." ascii
        $s5 = "The certificate is signed with an unacceptable PK alg (eg RSA vs ECDSA)." ascii
        $s6 = "summary: uptime=%llus hashrate 10s=%.2f 60s=%.2f 900s=%.2f H/s good=%llu total=%llu%s%s" ascii
        $s7 = "config: 'threads' must be >= 0 (0 = one per core, max 16)" ascii
        $s8 = "The certificate is signed with an unacceptable key (eg bad curve, RSA too short)." ascii
        $s9 = "config: 'tls' is not supported by this build (no TLS library linked)" ascii
        $s10 = "rifyTLS 1.3, server CertificateVerifytls13 %sDigital Signature" ascii
        $s11 = "config: unknown 'backend' '%s' (auto|cpu|cuda|gl)" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1543952 and 12 of them
}
