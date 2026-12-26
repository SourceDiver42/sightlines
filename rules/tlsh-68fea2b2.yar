rule Sightlines_tlsh_68fea2b2_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-68fea2b2"
        date = "2026-12-07"
        campaign = "tlsh-68fea2b2"
        family = ""
        hash = "711c93407fa3eb40cd603ae2ef8309b661799dda63d4695129aef1f7c012b728"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-68fea2b2.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "-0x5f*-0x3b;}QIgMYYVAqVzPhKbXICTJcQk=ciuDuJfzjoAwozkBoiwOzshH[mrJufPueNGIxRj_WGt(0x109)],ouOBQVZu$_g" ascii
        $s1 = "dnqmvA$TsF=BlKzEChGQUq(peel(hwWVCX_wqs_vihf(0x10e)));return bgvYlRbWvBJOERQ$UiFdHWsL('',kaC$SNktsSpf" ascii
        $s2 = "(0x552b7)];function spin(bcfv$BdBAGoQKBaXD_NdEcMrhGo,XjDvV$$lZ){var mrJufPueNGIxRj_WGt=PWuZmxMJWnUZL" ascii
        $s3 = "-parseInt(0x1141)],koKFdVLTqXQxZRspl=GtGBy$sozvBXkof+QOoLHrZjgmdFGSmZw,tHuRQHjxzNN=U$R$WMMO[koKFdVLT" ascii
        $s4 = "3c2e]]=TjvWGJeinPdxUL;typeof module===jXJoT_AUuKIbNLtchIumzNOoD[-0xea4+Math.max(parseInt(0x1362),0x1" ascii
        $s5 = "_wqs_vihf=PWuZmxMJWnUZL;c_UerxGyJBIuDCSHm['z']=z;var jXJoT_AUuKIbNLtchIumzNOoD=splitLane(hwWVCX_wqs_" ascii
        $s6 = "rseFloat(parseInt(0x2e87))],QIgMYYVAqVzPhKbXICTJcQk,IlIhdySiOcezpQnbxG_Imp,W_$SJuHDgQ,X_a$FXSNwWP,xn" ascii
        $s7 = "er(-parseInt(0x13bd))+-0x115f*0x1],W_$SJuHDgQ=aNR_lHbg*(ouOBQVZu$_giQiPwi+XjDvV$$lZ[Math.floor(-pars" ascii
        $s8 = "_giQiPwi<QIgMYYVAqVzPhKbXICTJcQk){IlIhdySiOcezpQnbxG_Imp=aNR_lHbg*(ouOBQVZu$_giQiPwi+XjDvV$$lZ[-0x1*" ascii
        $s9 = "qUPY;},PWuZmxMJWnUZL(U$R$WMMO,FQ$rD$VA);}(function boot(c_UerxGyJBIuDCSHm,TjvWGJeinPdxUL){var hwWVCX" ascii
        $s10 = " (function(OxtflR_RkEbwriL,Qs$qGw_qxtOIO){var IlcwjYDVoikT=PWuZmxMJWnUZL,hDuPmKvKUpNNmXaTO_SNSD=Oxtf" ascii
        $s11 = " splitLane(aoQTDrQOzrTfLhbc$HTHCDD){var USjCPpqh=PWuZmxMJWnUZL,mw_$viS=String[USjCPpqh(0x107)](-pars" ascii
    condition:
        filesize < 1048576 and 12 of them
}
