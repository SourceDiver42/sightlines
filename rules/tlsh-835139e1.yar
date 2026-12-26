rule Sightlines_tlsh_835139e1_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-835139e1"
        date = "2026-12-07"
        campaign = "tlsh-835139e1"
        family = ""
        hash = "1bb5ac722739b2e3180c95ce30608e04654dae3fad18bf8b83f1599c6bda9b30"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-835139e1.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "dB=U_oJN$P[CONrhAtQtdshK_aVV(0x1a3)](''),n$HuYeTqydosFMOfQtwuR=0x258a+Math.ceil(0x2429)+0x49b3*-pars" ascii
        $s1 = "1a56)+-0x387f],yeZFXvs$R=TwueMOTizkjEldbLRMzK*(n$HuYeTqydosFMOfQtwuR+aIxHcC$rdTXusIO$cJssw[0x12*-par" ascii
        $s2 = "253)*-0x2+parseFloat(parseInt(0x1259)));var LFatfOyNt__b=xGPlXAZckJvdq_UsgmHv[rHmBnDKaeW_$IMUM];if(N" ascii
        $s3 = "WnHsLgruuiTJLhxTEZ[-0x1*-0xdb2+-0xa0c+0x3a6*-0x1]]=CKGqeOoGsSVnnVKzAMUFF;if(typeof module===YkIMrRWn" ascii
        $s4 = "lFsdsR);}(function(jBCyBdlgkcJD,fpiAu_eeMPgOYKvAkHe$uXc){var qPItdMwcr=NwgF_AR$h,waEvWCjyJv$FmuBZobY" ascii
        $s5 = "iLuMpnHTBfmtfV(0x1a9)]('~')[veMWriLuMpnHTBfmtfV(0x1a3)](SJCZMJacxeZnbuGK_VVtzPwvE),nkXS$gSy_d[YkIMrR" ascii
        $s6 = "eFloat(-0x2)+0x15ca,CvkjE=new Uint8Array(MAqtec_k['match'](/.{1,2}/g)['map'](JbciEeg$cxvCdyvIDm=>par" ascii
        $s7 = "IMrRWnHsLgruuiTJLhxTEZ[0xd5f+-parseInt(0x23c5)+0x1668]]=module;var OdZFnWocdw$xkocJz=uBpnSru(veMWriL" ascii
        $s8 = "GsSVnnVKzAMUFF,pwtwlg$Y,KncxzxpJddgMFVtDMPAfFTFJ){var veMWriLuMpnHTBfmtfV=NwgF_AR$h;nkXS$gSy_d['bx']" ascii
        $s9 = "nt(0x4687)],x$sGmtli$zKbTYEETWjlsYMnPyr=PxrV_HO$WeVAKNdzdB[CONrhAtQtdshK_aVV(0x19d)];while(n$HuYeTqy" ascii
        $s10 = "DKaeW_$IMUM+F$GcP_J,DixKsxKI=bPvwIHxDSgEiiGdURc[WyvPVkzewzSu];return!DixKsxKI?(NwgF_AR$h['NsvYLX']==" ascii
        $s11 = "qVPxs=jBCyBdlgkcJD();while(!![]){try{var XxVNY_BPBSMOAW=Math['ceil'](parseFloat(qPItdMwcr(0x1a5))/(-" ascii
    condition:
        filesize < 1048576 and 12 of them
}
