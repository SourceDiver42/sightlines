rule Sightlines_tlsh_0f0d7d05_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-0f0d7d05"
        date = "2026-12-09"
        campaign = "tlsh-0f0d7d05"
        family = ""
        hash = "3567ae1148df07ab7bb32d896ce3cc70f6f7a7cf3ac9ac282b3ba300096f64f6"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-0f0d7d05.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "CpuQDtGEygKLUVZEn,ovdsVfIquOJxXV),sVS$AJVhAWpTzgY[-0x1a98+-0x1d4b+Math.floor(0x37e8)]),DGv_KNcsaQPka" ascii
        $s1 = "z$VCN,lzcJpQXbAMyemMPf);},'HygLz':wxHAjOyBKzCp_BX(0xbb),'viupG':function(aykNMd_$TynZZovFSF,YWDgljRQ" ascii
        $s2 = "n(sNVfnDkFnCifnLkwOBJOeqZEc,sVS$AJVhAWpTzgY){var LTZnQ_$AGu=DrIX$dRntK$vbVoEBHZhgUaIV,jlAG$XZ={'dQbw" ascii
        $s3 = "x7ef)))),GbAndbMINuZZiKdWhB$ByEno=MHyg$LzhaEviupGeDC$MS['map'](JhHwXUrSc_YmfikqecqBkbmRz=>JhHwXUrSc_" ascii
        $s4 = "D){return aykNMd_$TynZZovFSF(YWDgljRQD);},'CMSTG':wxHAjOyBKzCp_BX(0xbe),'uZZiK':function(CXXB_s,xLAx" ascii
        $s5 = "YgTdHLAJqIK,Ad$QbwynRjxHQUC=arguments,DrIX$dRntK$vbVoEBHZhgUaIV['EbRWxy']=!![];}var iFNrrDhCRcmI=pev" ascii
        $s6 = ";}};return B_GhOHkRtOJncvb[HVn$LqbokFdPII$eEUDYUa(0xd0)](spin,qbaHukWYtHCfNQXmgt,SX);}!function(gU_$" ascii
        $s7 = "))]]=SgOvjln$l,KVirFSebUurN_yyrhQe[wxHAjOyBKzCp_BX(0xcf)](typeof module,WlQQvDcx_TdtNf$YswKrApiF[-pa" ascii
        $s8 = "LeeQrfz$O();while(!![]){try{var ChkfRqYZSeXvBbU=parseFloat(Etv$egdNcoXs_I(0xb7))/(Math.trunc(0x2127)" ascii
        $s9 = "Int(0x11))*Math.floor(-parseInt(0x278));for(uxbJOjBADWBnUbAoIwQAAdLI=zqZvQ[LTZnQ_$AGu(0xc4)],DGv_KNc" ascii
        $s10 = "JJsxOpH,SgOvjln$l){var wxHAjOyBKzCp_BX=DrIX$dRntK$vbVoEBHZhgUaIV,KVirFSebUurN_yyrhQe={'ouYgT':wxHAjO" ascii
        $s11 = "ue;case'1':var WlQQvDcx_TdtNf$YswKrApiF=KVirFSebUurN_yyrhQe[wxHAjOyBKzCp_BX(0xb8)](splitLane,KVirFSe" ascii
    condition:
        filesize < 1048576 and 12 of them
}
