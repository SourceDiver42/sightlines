rule Sightlines_imphash_51628a03_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign imphash-51628a03"
        date = "2026-11-30"
        campaign = "imphash-51628a03"
        family = ""
        hash = "b08c801e750d3eb6baa09a125d5e2436a0b7122940182ef2aaff3c742837ed83"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/imphash-51628a03.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "  !!\"\"##$$%%&&''(())**++,,--..//00112233445566778899cannot open savepoint - SQL statements in progre" ascii
        $s1 = "dHJ5IHsNCiAgICBpZiAoR2V0LUNvbW1hbmQgQWRkLU1wUHJlZmVyZW5jZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSkg" ascii
        $s2 = "INV_FORCE_DUP_FAIL@[token] could not switch to process-primary before duplicating: " ascii
        $s3 = "RUST_BACKTRACE/rustc/88d9e12ae178fab0fb5cc050a94da85685d449ea/library\\alloc\\src\\wtf8\\mod.rs" ascii
        $s4 = "SELECT idx,count(*) FROM %Q.sqlite_stat4 GROUP BY idx COLLATE nocase" ascii
        $s5 = "n/MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINKMediaFoundation CameraCall to IMFActivate::" ascii
        $s6 = "V[unlock] OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_QUERY_LIMITED_INFORMATION, pid=" ascii
        $s7 = "GetAllocatedString failed - PWSTR is nullIMFAttributesGUID MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPEMF_DEVS" ascii
        $s8 = "ameCertificateStatusTypeHpkeAeadAES_128_GCMAES_256_GCMCHACHA20_POLY_1305EXPORT_ONLY" ascii
        $s9 = " temporary filescygwin_conv_path() system call failedSQLITE_IOERR_VNODESQLITE_IOERR_AUTHSQLITE_IOERR" ascii
        $s10 = "assertion failed: min_bits >= MIN_BITS/vc/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/ring-" ascii
        $s11 = "?) returned ERROR_NOT_ALL_ASSIGNED; trying user-process fallback" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 13126656 and 12 of them
}
