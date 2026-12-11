rule Sightlines_tlsh_6a30ce1b_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-6a30ce1b"
        date = "2026-12-09"
        campaign = "tlsh-6a30ce1b"
        family = "mirai"
        hash = "5dadeae333e2b67d79d1c00036f0299fa80f71c6c59795e03f51da779554b9e6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-6a30ce1b.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "unknown argument '%s' (usage: spiderminer -c <config.json> [-b auto|cpu|cuda|gl] [-t <threads>] [-v]" ascii
        $s1 = "config: unknown 'algo' '%s' (sha256d|scrypt|randomx|kawpow)" ascii
        $s2 = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" ascii
        $s3 = "config: bad 'affinity' spec '%s' (use e.g. 0-3 or 0,2,4,6)" ascii
        $s4 = "kawpow: epoch %d ready (light cache %.1f MiB; the %.1f GiB dataset is computed item-by-item - CPU is" ascii
        $s5 = "The CRL is signed with an unacceptable key (eg bad curve, RSA too short)." ascii
        $s6 = "The CRL is signed with an unacceptable PK alg (eg RSA vs ECDSA)." ascii
        $s7 = "The certificate is signed with an unacceptable PK alg (eg RSA vs ECDSA)." ascii
        $s8 = "randomx: cache ready (%s AES, %s, %llu MiB)" ascii
        $s9 = "randomx: building dataset (2.1 GiB) with %d thread(s)" ascii
        $s10 = "summary: uptime=%llus hashrate 10s=%.2f 60s=%.2f 900s=%.2f H/s good=%llu total=%llu%s%s" ascii
        $s11 = "config: 'threads' must be >= 0 (0 = one per core, max 16)" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1475440 and 12 of them
}
