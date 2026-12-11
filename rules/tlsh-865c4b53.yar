rule Sightlines_tlsh_865c4b53_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-865c4b53"
        date = "2026-12-07"
        campaign = "tlsh-865c4b53"
        family = ""
        hash = "0d4f124b2d6622d276d777f7106972219f9b310edb5df8149c253da7c013d6d8"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-865c4b53.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ">,;1@8E?HJFKL-AC52BM0<G:/7D6I4.=39UVOT+NSR" wide
        $s1 = "44444444digit($self, chr, default=<unrepresentable>, /)" ascii
        $s2 = "5UIGHUR KIRGHIZ YEH WITH HAMZA ABOVE WITH ALEF MAKSURA" ascii
        $s3 = " AND LEFT SEMI-&WARDS AND LEFTWARDS OPEN CIRCLE ARROWS" ascii
        $s4 = "1DIVIDED BY HORIZONTAL BAR AND TOP HALF DIVIDED BY" ascii
        $s5 = "'WITH OPEN ARM ENDING IN ARROW POINTING " ascii
        $s6 = "%NEGATIVE SQUARED LATIN CAPITAL LETTER" ascii
        $s7 = "\" WITH EXCLAMATION MARK WITH LEFT R," ascii
        $s8 = "\" WITH HORIZONTAL MIDDLE BLACK STRI" ascii
        $s9 = "P!IGHUR KAZAKH KIRGHIZ ALEF MAKSURA" ascii
        $s10 = "UPPER BODY TILTING FROM HIP JO" ascii
        $s11 = "EXTENDED ARABIC-INDIC DIGIT FOU" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 1518016 and 11 of them
}
