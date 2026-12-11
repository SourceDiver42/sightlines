rule Sightlines_tlsh_51426235_mirai
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-51426235"
        date = "2026-12-05"
        campaign = "tlsh-51426235"
        family = "mirai"
        hash = "0bb1e6a3be4fe5294ea2c5f1463f298a05e6deba4601c3fa64180859ee7d13c6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-51426235.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "cannot create TLS data structures: ABORT" ascii
        $s1 = "cannot allocate memory in static TLS block" ascii
        $s2 = "Invalid multibyte format string." ascii
        $s3 = "FFFFFFFFFFFFFcZZWFFFFFFFFFFFFYH[?cHEcFHWH[ZDE%OCZZZZ=FFFFXHFF_<<<<<<" ascii
        $s4 = "FATAL: exception not rethrown" ascii
        $s5 = "EUQ\\J),HMP.5;VY9=@D'GKN" wide
        $s6 = "npxXoudifFeEgGaACSnmcs[" ascii
        $s7 = "999999999999rtqsrtrtqs'(rtxyrtrtrtpu" ascii
        $s8 = "032[999]H__,,,,0000^^99994" ascii
        $s9 = "D\"D$D&D@DBDDDdDfF\"FDFfUUUf`" ascii
        $s10 = "<<<<<<dddddFFFFFE<=FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF9%%%%%%%%%%%%%%%%%%%%" ascii
        $s11 = "fffffbffff&fDDDDDDDdDDD$\"\"\"\"\"\"\"b" ascii
    condition:
        uint32(0) == 0x464C457F and filesize < 1048576 and 12 of them
}
