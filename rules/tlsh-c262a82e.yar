rule Sightlines_tlsh_c262a82e_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c262a82e"
        date = "2026-12-25"
        campaign = "tlsh-c262a82e"
        family = ""
        hash = "0d940cab6152c58dfd3389475ee4636a18fb631019f70e85830fde5f15225a77"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c262a82e.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "['qBJXgz']=!![];}var EGukJfZxjQwfjCoENkJRPm=Z_JftdGYBa$mgLOOvLV[Math.max(-0x42e,-0x42e)+parseInt(0x1" ascii
        $s1 = "-0x5*0x49e+0x188+Math.ceil(0x158f);}MUBgjDuSbrqFPrNNlH=muKCdAmmg[z_CtuDeodbubrTLfLxhNEZ(0xb4)],Y$mGa" ascii
        $s2 = "r(-0x2));var NEOjyHPvxFxKTsEbRlnfM=Z_JftdGYBa$mgLOOvLV[YuaAjibY__Aix];if(ejeAM$ABCX$Jm['qBJXgz']===u" ascii
        $s3 = "seInt(0x2a56)));if(LMOmRMuzlBDC$_g===Nt$OVOvygv_qEx)break;else ybWGC$gapJsIqK_tIQTLIPoxiR['push'](yb" ascii
        $s4 = " (function(pVdfuBfEo,Nt$OVOvygv_qEx){var wTecDeULqwqHuWPwYEoU=ejeAM$ABCX$Jm,ybWGC$gapJsIqK_tIQTLIPox" ascii
        $s5 = "iR=pVdfuBfEo();while(!![]){try{var LMOmRMuzlBDC$_g=-parseFloat(wTecDeULqwqHuWPwYEoU(0xbe))/(-parseIn" ascii
        $s6 = "$ABCX$Jm;lFz$CLSGiSMoJAZyznaCdAW['z']=z;var GOWVWJeX_Vg=splitLane(fhVegJqRIxb$QaqwD$sfQHzAA(0xb6));l" ascii
        $s7 = "Int(0x431)),Pxk_qjpNDnytHJQ=peel[IaWUguaEBALhnTMXFcDZ],C$IX_AzQckFNVwnAoe=Pxk_qjpNDnytHJQ('',peel(fh" ascii
        $s8 = "X);}(function boot(lFz$CLSGiSMoJAZyznaCdAW,tBdHYKa$qqgYAoFLzTnb){var fhVegJqRIxb$QaqwD$sfQHzAA=ejeAM" ascii
        $s9 = "x10b)*-0x22+0x1*parseFloat(-parseInt(0x34f))],g_uBpBD_awn=MBqKLyfNxEYHDtfPVZ$z_HpFZMx%MUBgjDuSbrqFPr" ascii
        $s10 = "ChATc$d[KwZrTvZLAlBhlF(0xc3)](wbVM_dfhoZoUbU_CF);}function ejeAM$ABCX$Jm(OpRnIujerZaUNHwow,onJAesiCb" ascii
        $s11 = "vxFxKTsEbRlnfM=ejeAM$ABCX$Jm['mGEInc'](NEOjyHPvxFxKTsEbRlnfM),OpRnIujerZaUNHwow[mTUJ_vtIcPQmfZOUZPlk" ascii
    condition:
        filesize < 1048576 and 12 of them
}
