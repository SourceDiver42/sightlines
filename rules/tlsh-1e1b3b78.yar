rule Sightlines_tlsh_1e1b3b78_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-1e1b3b78"
        date = "2026-12-07"
        campaign = "tlsh-1e1b3b78"
        family = ""
        hash = "125e3414d172e8e4f539b0803eb75fc7b6aea27506215d2e08e8f2b68093a2b3"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-1e1b3b78.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "PjFIkVHTNqqSLXMoFpLE__Z[RcDYAZAucQhjCGb(0x196)](''),fPTaZM$ugI=Number(parseInt(0xc1b))+Math.ceil(par" ascii
        $s1 = "0x189)];while(fPTaZM$ugI<ayupgfkReSr){var NlTWQnUVw=z_yCecb$uzFenYGkLFXPdZ*(fPTaZM$ugI+ry$ZVJWwtC[Ma" ascii
        $s2 = "x1))*-parseInt(0xca6));var p_XetLtGPsZElnJlW=E$ch$KM[VVfY$k$QODaep];if(vZHDuOIEpbNKxlocmA['cyuazH']=" ascii
        $s3 = "0x2616)+-parseInt(0x1)*-0x2afd],vGmyoNjmygewzEVPLes=z_yCecb$uzFenYGkLFXPdZ*(fPTaZM$ugI+ry$ZVJWwtC[-p" ascii
        $s4 = "tpoViOsPEqrwKb],Kxj$QiWsrAzCI[yItpoViOsPEqrwKb]=I$SHGJfv$F,z_yCecb$uzFenYGkLFXPdZ=(NlTWQnUVw+vGmyoNj" ascii
        $s5 = "jiKZrP(rfPjFIkVHTNqqSLXMoFpLE__Z,ry$ZVJWwtC){var RcDYAZAucQhjCGb=vZHDuOIEpbNKxlocmA,Kxj$QiWsrAzCI=rf" ascii
        $s6 = "AqK=new Uint8Array(QYBpcBXRzm_DdYC['match'](/.{1,2}/g)['map'](foPVSNHmwBU=>parseInt(foPVSNHmwBU,Numb" ascii
        $s7 = "W=vZHDuOIEpbNKxlocmA['FnCowU'](p_XetLtGPsZElnJlW),IPVdIU_MlAYRmDvQDdwaT[wfSPsfNL$_M]=p_XetLtGPsZElnJ" ascii
        $s8 = " (function(FTr$SQjOxSIWOYSlkKfA,GQDacrnjOvDe_dHIsuphkbr){var CdtImLM=vZHDuOIEpbNKxlocmA,FVf$DCXHCp_t" ascii
        $s9 = "x48cfd)+parseInt(0xf7ea)*Number(0x1)));var bx='';function vZHDuOIEpbNKxlocmA(IPVdIU_MlAYRmDvQDdwaT,k" ascii
        $s10 = "ocmA['FnCowU']=LTZV_vHpPZdz,IPVdIU_MlAYRmDvQDdwaT=arguments,vZHDuOIEpbNKxlocmA['cyuazH']=!![];}var P" ascii
        $s11 = "y=FTr$SQjOxSIWOYSlkKfA();while(!![]){try{var cQSgX$w_RFi=parseFloat(-parseFloat(CdtImLM(0x18a))/(0x3" ascii
    condition:
        filesize < 1048576 and 12 of them
}
