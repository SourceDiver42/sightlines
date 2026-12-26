rule Sightlines_tlsh_c3f3eaa8_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c3f3eaa8"
        date = "2026-12-25"
        campaign = "tlsh-c3f3eaa8"
        family = ""
        hash = "027facdd9137c6bf68f95cfe9ea8a9947ec832ea2ad513000505f6921636dee3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c3f3eaa8.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = ")+-parseInt(0x740);while(AxzL$K<ViGjocMQfLNowPYnBkqc$Vp_J){jZkuTtqevnDiMWl$snIk$yIBB=aoHrZrk_PceGXES" ascii
        $s1 = "r(-0x1b63)+0x2600],YpA$TlVuOr=nXUmjy$gqBm_ZrByeVHkBBcvbXR+vsjeyAMlCM__E,eDoMIkIRFD=f_$PSNxTG[YpA$TlV" ascii
        $s2 = "oB(0x131)]('');}function splitLane(DHPJ_ftFEWZEcfFmWvXyXj){var pdwgXnOYOCZM_mk_cYY=jlrCaEgQNkGnkSJv_" ascii
        $s3 = "GnkSJv_xUxnjt_D['BSftfc']=!![];}var vsjeyAMlCM__E=kPpTRQgHgTTGOqfUuqMhrry[-parseInt(0xa9d)+Math.floo" ascii
        $s4 = "0x23ce+Number(parseInt(0xf))*0x3c1],asyQZeJmWQaJUTrFGP=jZkuTtqevnDiMWl$snIk$yIBB%ViGjocMQfLNowPYnBkq" ascii
        $s5 = "2c8e*parseFloat(0x1));var fXsXSUnuZDgtU=kPpTRQgHgTTGOqfUuqMhrry[nXUmjy$gqBm_ZrByeVHkBBcvbXR];if(jlrC" ascii
        $s6 = "EV){var Af$MVWVAToB=jlrCaEgQNkGnkSJv_xUxnjt_D,oCvZgIdkaR_j=[],AxzL$K=-parseInt(0x57)*parseInt(0x35)+" ascii
        $s7 = " (function(k__eKzibBpEZhlRjdsf,mCajgNxjzVMmlJgDOlQb){var XayKeUUBgnpKriOPJMTthYw=jlrCaEgQNkGnkSJv_xU" ascii
        $s8 = "(0x1a,parseInt(0x1a))*-0x3b],mHdjO_aIG=aoHrZrk_PceGXESIzLMSH*(AxzL$K+yDQeTtiXEV[-0x923*-0x3+Math.flo" ascii
        $s9 = "aFMkCrAx_xnI,aoHrZrk_PceGXESIzLMSH=(jZkuTtqevnDiMWl$snIk$yIBB+mHdjO_aIG)%yDQeTtiXEV[parseInt(0x10c6)" ascii
        $s10 = "n_JHmIxAAizYzUKVQEh){var kPpTRQgHgTTGOqfUuqMhrry=kBBTXIfMEsiWCyh();return jlrCaEgQNkGnkSJv_xUxnjt_D=" ascii
        $s11 = ")+Number(parseInt(0x212))*parseInt(0x7)]]=B$ysdRRc_py;typeof module===PEaGiVPIXUZMmLKZj_LA[-0x236d+p" ascii
    condition:
        filesize < 1048576 and 12 of them
}
