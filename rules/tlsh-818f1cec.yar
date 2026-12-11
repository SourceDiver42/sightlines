rule Sightlines_tlsh_818f1cec_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-818f1cec"
        date = "2026-12-07"
        campaign = "tlsh-818f1cec"
        family = ""
        hash = "0abbc463a923437e788c99175fd910bb1af4cf91d2c20a717aa7a9e600603069"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-818f1cec.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "ents,xWYERPcPtVEhcM['WYpXiG']=!![];}var As_cNRCqunSF=uFSjbeWjm_FGnkkiNGr$SuG[-parseInt(0x1)*0x1d69+M" ascii
        $s1 = "t(0x352));var KE$IDPVHJnWVCMxzivuU=uFSjbeWjm_FGnkkiNGr$SuG[yvkEpCjIDqRgcSgwfwRPZpF];if(xWYERPcPtVEhc" ascii
        $s2 = "ath.floor(-0x1ca2),GWiXmoaYM=new Uint8Array(FftsmzC$rFJu['match'](/.{1,2}/g)['map'](Nd_MePrkUgtKR=>p" ascii
        $s3 = "IWBUm$YVOZxvG();while(!![]){try{var lllHYmCdFLeVK$KcWCQIJuHo=parseFloat(VumQkltWaEeDFqDgiNYjp(0x149)" ascii
        $s4 = "vck);return lLaGsEKSFAwldagV;};xWYERPcPtVEhcM['SDGmtT']=RHDY$nFpNmIAn$MqsWAITqY,iTCNXc$WzHBAXr=argum" ascii
        $s5 = "ivuU;},xWYERPcPtVEhcM(iTCNXc$WzHBAXr,aCmMfwhzyu_rlFfEZeEVFQK$X);}(function(x_$jsYOJLwYeZzPIfBTaX,GpC" ascii
        $s6 = "eHIPeRdmVvMW(0x14e)];while(dEbvDtbZTQtU<RY_kvOVzRhBVW$OV){var daahBc_PRqq$MEawgDn=cF_VDTNpFRQ$fSvf*(" ascii
        $s7 = "[heHIPeRdmVvMW(0x141)]('');}var qfaskP_w=String[iYMRCWeJqTJGUvLtc(0x140)](0x1283+-parseInt(0x375)+-0" ascii
        $s8 = "cM,ZN$VMBhDJU$pVERW=di$$FDsQVCO[heHIPeRdmVvMW(0x13e)](''),dEbvDtbZTQtU=Math.floor(-parseInt(0x19c2))" ascii
        $s9 = "ZzPIfBTaX['bx']=bx;function jjEfnoXcOijCx(di$$FDsQVCO,jfSQepOaB_bhSF){var heHIPeRdmVvMW=xWYERPcPtVEh" ascii
        $s10 = "eInt(0x9)*-0x12e]]=GpCBCcdwsJjhNJbFOUyPahqI;if(typeof module===XrkLVrHzlwhN[0x1d2d+0x12b9+Number(-pa" ascii
        $s11 = " (function(eyXTIWBUm$YVOZxvG,LwfVMTJHfRNxc){var VumQkltWaEeDFqDgiNYjp=xWYERPcPtVEhcM,gvtfV$troT=eyXT" ascii
    condition:
        filesize < 1048576 and 12 of them
}
