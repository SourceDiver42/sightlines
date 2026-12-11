rule Sightlines_tlsh_60efc7ed_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-60efc7ed"
        date = "2026-12-08"
        campaign = "tlsh-60efc7ed"
        family = ""
        hash = "05a91a3aaa53ecfe4e325425435bcbe97ab36c119c95e4868847ef2c9c33b77e"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-60efc7ed.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "UX_RkmRqnNbC,XCEwoqg$Lv$khFTBnAGlh);}},SglEL$Sv=String[SKVdKeM$AbRjWjqaSkGOp(0xf3)](0x41+-0x665+pars" ascii
        $s1 = "ErqcFyimpxXrgaYdAEdv=bsMelZnQVGMlxOW_Bid[GIwGeyq$pBRh$tPWWdcsMU(0x102)],TjejmurSKaJMc=0xf76+parseInt" ascii
        $s2 = "d+-parseInt(0xa70)*0x5]]=xjgMLOy_XP$fwd,LviozqWUdhwBLxpTKHqcDZD[Xp_mfwVYitP(0x107)](typeof module,uN" ascii
        $s3 = "x75*-parseInt(0x3)+0x78b);var TJLfLJPhhhCB=jC$zVhiZ$iRtCrj[bKpbbOnNWVoisuAMyRKG];if(hAJAesq_JLSEuFAC" ascii
        $s4 = "guments,hAJAesq_JLSEuFACQC['kVJPtW']=!![];}var fQiIoPmtwWPNHeadHXiQlepY=jC$zVhiZ$iRtCrj[-parseInt(0x" ascii
        $s5 = "d$mZu(0xf4)](spin,qX_gDrR,SX);}!function(zuJdVXGkXx_Lm$KBKvBCbyqw,xjgMLOy_XP$fwd){var Xp_mfwVYitP=hA" ascii
        $s6 = "(cHL$KMIcutXeVBz,uqOt_NAFcZjLdxq$RdbRhnSDRu);},'woLGp':Xp_mfwVYitP(0xf2)};zuJdVXGkXx_Lm$KBKvBCbyqw['" ascii
        $s7 = "0f6))+-parseInt(0x19cd)+0x1d67*parseInt(0x2))],SnmhDZgoGxyn_CHjI$uCuf=LviozqWUdhwBLxpTKHqcDZD[Xp_mfw" ascii
        $s8 = "8a)+Math.trunc(parseInt(0x1204))]),sefbPKRdhWvyxTvPot=(HBmpAHK_s$zfgi=LNKYAYNKfMtvX$Z[GIwGeyq$pBRh$t" ascii
        $s9 = "JAesq_JLSEuFACQC,LviozqWUdhwBLxpTKHqcDZD={'JLfLJ':function(JBnRAG_UMVtZrG$DbpQjyWZOGIE,kGxQjykFeaAxw" ascii
        $s10 = ",ZErqcFyimpxXrgaYdAEdv);)gUNCYafOIgX=LNKYAYNKfMtvX$Z[GIwGeyq$pBRh$tPWWdcsMU(0xff)](THwkUqfhZjNSzxeSA" ascii
        $s11 = "kgYN_RzYLVdL){return JBnRAG_UMVtZrG$DbpQjyWZOGIE(kGxQjykFeaAxwkgYN_RzYLVdL);},'BWfQi':function(vUfc$" ascii
    condition:
        filesize < 1048576 and 12 of them
}
