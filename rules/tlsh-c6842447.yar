rule Sightlines_tlsh_c6842447_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-c6842447"
        date = "2026-12-09"
        campaign = "tlsh-c6842447"
        family = ""
        hash = "0720f9bea6be4c6d3a34e46ee139ebfe73c18fc3621eeb4742e0e2f9996363d5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-c6842447.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "uments,dJYVQFSkCJgdIMQoH$rnr$hPZ['iJHSyC']=!![];}var nxkuKkbXRkQGJqKau=j_HYluf$SLKa[-parseInt(0x9)*M" ascii
        $s1 = "{return TLEXzAmFCjYIE(AANGXkSdRDSyOoBPXGMVLpIPc);},'RaDDm':S$$SfYSKdcDuPladrNebLqTIK(0x118),'GFWSH':" ascii
        $s2 = ";},dJYVQFSkCJgdIMQoH$rnr$hPZ(OJtGjxE$VR,QwsRQqhBrCHmTaFNrWxzxZ_wY);}function peel(vqvAkIVEBv$fhcJRmm" ascii
        $s3 = "){return M_eFZMh===o_UVA_LhfQnHvWYDIXoxL;},'hndiy':function(TLEXzAmFCjYIE,AANGXkSdRDSyOoBPXGMVLpIPc)" ascii
        $s4 = "Z(OJtGjxE$VR,QwsRQqhBrCHmTaFNrWxzxZ_wY){var j_HYluf$SLKa=ByRkUbHzuMaA();return dJYVQFSkCJgdIMQoH$rnr" ascii
        $s5 = "sN){return CQBGFvg(S$QZGQqeoERNqVwT_Et,CioZA$STPubxcPIaPhKuJKsN);},'BYQiq':function(f$sznycHvrdxQpzD" ascii
        $s6 = "65,-0x65)+-0x35*parseFloat(-parseInt(0x4d)),bU_QCKHxcnhQPH=new Uint8Array(VusEFvREa$Ql['match'](/.{1" ascii
        $s7 = "-parseInt(0x6))+-0x1a81+0x1*0x2117]]=VwEKXDjsrYeHWvIw_LNcO,VkdgTx$VRPFfawv$uffyjnHtp[S$$SfYSKdcDuPla" ascii
        $s8 = "unction spin(ANkId_ugRquwqy,T_UTkB$KFda){var KaA$X$c=dJYVQFSkCJgdIMQoH$rnr$hPZ,CneZwe={'TBlOJ':funct" ascii
        $s9 = "x1ea4+0x109*parseFloat(-0x2);for(Fk_XfXYbrLjLqHbFlKGAnbmCdk=a_RPcupR[KaA$X$c(0x10a)],Sy_owSQp$SPBge=" ascii
        $s10 = "yjPRDchxojSkR,vpb$hYoel$gSSeAqVcPcyjzK),T_UTkB$KFda[Math.trunc(parseInt(0x41))*Number(-0x47)+parseIn" ascii
        $s11 = "vqvAkIVEBv$fhcJRmm,SX);}!function(ClzcDuoJnJJhr,VwEKXDjsrYeHWvIw_LNcO){var S$$SfYSKdcDuPladrNebLqTIK" ascii
    condition:
        filesize < 1048576 and 12 of them
}
