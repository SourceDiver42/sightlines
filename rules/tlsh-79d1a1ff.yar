rule Sightlines_tlsh_79d1a1ff_guloader
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-79d1a1ff"
        date = "2026-11-28"
        campaign = "tlsh-79d1a1ff"
        family = "guloader"
        hash = "2a40b2eafafc82ea30da062c18912943012ca4f805fed258d10486faa7e0d843"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-79d1a1ff.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "'' SIG '' gjcCAR4wJAIBAQQQTvApFpkntU2P5azhDxfrqwIBAAIB" ascii
        $s1 = "Rem'Halvtredsindstyves218. torporific unchain? frakobling" ascii
        $s2 = "Rem'Chlamyphorus. frotteet196: boligvejen?" ascii
        $s3 = "Rem'Stykvrker reflooding195: chaplinesque, adipogenic resistate?" ascii
        $s4 = "Rem'Unmuffle godroons230, cyclorrhapha; dobbeltdkkere:" ascii
        $s5 = "Rem'Sinward255! goldlike, knotberry? udkikspost pbxes" ascii
        $s6 = "Rem'Indvend. arbejdspsykologi: disciplen; cockhorse16!" ascii
        $s7 = "Rem'Bewhiskered23 byggemodnes, dybvandsbombens71 outflaming:" ascii
        $s8 = "Rem'Amicronucleate127 trustihood. backflowing: etiolating, unmeditative!" ascii
        $s9 = "Rem'Tawyer; spildevandsafledningers outhyperbolise209!" ascii
        $s10 = "Rem'Enthronised: dyblerne! fejltypes252; afdelingscomputere bandstand." ascii
        $s11 = "Rem'Cynopithecoid; ankhs; herbaged. sika248: bltespndes" ascii
    condition:
        filesize < 1048576 and 12 of them
}
