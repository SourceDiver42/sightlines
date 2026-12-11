rule Sightlines_tlsh_486feb6d_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-486feb6d"
        date = "2026-12-07"
        campaign = "tlsh-486feb6d"
        family = ""
        hash = "27b92a336c2158af0556e1ab20f17c0b26180800f465c334354f461e7bd4ea98"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-486feb6d.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "4)+Math.trunc(0x11d)],bivLJDLeBSjpakqOYVEaZw+=0x8ec+-0x2dc+-0x60f;}return wVngyiCEWAUVBszqtu[LffAK_g" ascii
        $s1 = "aSPVeIZiH=QpGhXXTsPyDNWAXCzgqQ$jhw$y();return JxJ$tzQ_kjnK=function(vpBxqz_cR_DsF,yuohaxUpiHDnVm){vp" ascii
        $s2 = "88)];while(bivLJDLeBSjpakqOYVEaZw<DPjJNKwcn){var qkCIEWAyoFPq_wf$W=ZdTJSUre_OWsvBxYlqR*(bivLJDLeBSjp" ascii
        $s3 = "S=JxJ$tzQ_kjnK,wVngyiCEWAUVBszqtu=pjYKj[LffAK_gDCg_uTCAGQCS(0x87)](''),bivLJDLeBSjpakqOYVEaZw=Math.t" ascii
        $s4 = "bi){var F$G_SnkS=JxJ$tzQ_kjnK,LyDMYMdYtxhyEONmUgVpYsD=rY_IkzQ_wD();while(!![]){try{var y_TOOyZWEMEjC" ascii
        $s5 = "DCg_uTCAGQCS(0x89)]('');}var QgyjXVAuRapvLWcAXTGo=String[wMEhysmSIlmxBlbDAvDqQapwR(0x7c)](parseInt(0" ascii
        $s6 = "xJ$tzQ_kjnK;jXMmEgUeOcYz$zMnj['bx']=bx;function yeVlI$adYvo_dKJa(pjYKj,phDtr){var LffAK_gDCg_uTCAGQC" ascii
        $s7 = "oat(parseInt(0xb)));var tXtCCXtzjAkAZMGMPtTaH=yvfgUlzCoWqVAimO$aSPVeIZiH[vpBxqz_cR_DsF];if(JxJ$tzQ_k" ascii
        $s8 = "zqtu[kCJdfNDUTqj]=qeptMKPLwXXmX$q_IZTeoZQwBZJ,ZdTJSUre_OWsvBxYlqR=(qkCIEWAyoFPq_wf$W+N$PKYWHKmhmiTYx" ascii
        $s9 = "pwR(0x87)](QgyjXVAuRapvLWcAXTGo),jXMmEgUeOcYz$zMnj[slloDzi[parseInt(0x1)*parseInt(0x2326)+-0x4*parse" ascii
        $s10 = "zrB,o$PCMSTvfSUUW=vksybbZlpx_vSZDOoYv[LsXgjrmInmuKmOR];return!o$PCMSTvfSUUW?(JxJ$tzQ_kjnK['WVloAW']=" ascii
        $s11 = "EgUeOcYz$zMnj[slloDzi[-0x86d*-parseInt(0x2)+-0xb15+-0x5c3]]=module;var NDja_v_TjHxuSpMa=yeVlI$adYvo_" ascii
    condition:
        filesize < 1048576 and 12 of them
}
