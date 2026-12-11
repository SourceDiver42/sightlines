rule Sightlines_tlsh_7aea9b56_vshell
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-7aea9b56"
        date = "2026-12-08"
        campaign = "tlsh-7aea9b56"
        family = "vshell"
        hash = "0c2f3c55923ac4be5acbdc36a20772d8ff1bdb7b18f6cd5addd69caaa067d2ad"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-7aea9b56.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "GC mark terminationGC work not flushedIDS_Binary_OperatorINADEQUATE_SECURITYINITIAL_WINDOW_SIZEKhita" ascii
        $s1 = "125200204206304400404443500625755: `://:80::1?*[???ACKAprAugCWDChiDSADecE: EOFETHEtaFebFriGETGetHanI" ascii
        $s2 = ": JanJulJunLaoMD4MD5MarMayMonMroNaNNkoNovOctPUTPWDPhiPsiRSARhoSETSatSepSunTTLTauThuTueURIUTCVaiViaW:" ascii
        $s3 = "(:3=<9387@H\\N@DWE78PmQW_bghg>Mqypdx\\egc" ascii
        $s4 = "srefusing to use HTTP_PROXY value in CGI environment; see golang.org/s/cgihttpproxyx509: a root or i" ascii
        $s5 = "Unprocessable EntityX-Oss-Content-Sha256X-Oss-Hash-Crc64ecmaX-Oss-Security-Tokenapplication/atom+xml" ascii
        $s6 = "ication/x-gca-compressedapplication/x-java-jnlp-fileasn1: string not valid UTF-8big: misuse of expNN" ascii
        $s7 = "alformed subjectUniqueIDx509: malformed tbs certificatezone must be a non-empty string (types from d" ascii
        $s8 = "ng idle conn %p (forSingleUse=%v, maxStream=%v)reflect: embedded interface with unexported method(s)" ascii
        $s9 = "got CONTINUATION for stream %d; expected stream %dhttp: putIdleConn: CloseIdleConnections was called" ascii
        $s10 = "writeBytes with unfinished bitsx509: certificate is valid for x509: malformed GeneralizedTimex509: m" ascii
        $s11 = "me or InsecureSkipVerify must be specified in the tls.Configx509: invalid signature: parent certific" ascii
    condition:
        filesize < 15204352 and 11 of them
}
