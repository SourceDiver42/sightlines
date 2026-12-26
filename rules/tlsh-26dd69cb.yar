rule Sightlines_tlsh_26dd69cb_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-26dd69cb"
        date = "2026-12-25"
        campaign = "tlsh-26dd69cb"
        family = ""
        hash = "6d87cf0b387c600568589a7c9da6eebb1dfad389479e96772c0546de425960b5"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-26dd69cb.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "var ZoKOzU_sLXonJDHEJhcX=g_YjtQTNaYhPAy,TQ_vuSGZKUVNqegJ=[],TzYvzHPiOTY=Math.max(-0x1d7c,-parseInt(0" ascii
        $s1 = "NqegJ[VMkKhyWBTK_D$VrTe]=wOASrw__t,pUFsQqi=(sTZVoKjbDphwEEvMzwy+O$tj_Cys)%mElFsqgrdaePOQoAtLZLj[0x77" ascii
        $s2 = "61),-0x437318+parseInt(0x6e6ffd)+0x1d5270];function spin(MaCIhSede$KmTIDuLCK,mElFsqgrdaePOQoAtLZLj){" ascii
        $s3 = "4552+parseInt(0x1a0f6b)+-parseInt(0x21765)*0x6));function g_YjtQTNaYhPAy(jXPKNAFkzWDEbt_$Trr,qswmEvc" ascii
        $s4 = "kXh']=!![];}var quUrVeZxmIDAQnTooslX$rgm$l=xoSiNNZkqbhnDjKk[-parseInt(0x53c)+Math.max(-0x6,-0x6)*0x5" ascii
        $s5 = "1d+0x23ea],OelCaFlbIxHjLqDXrIAdD=SPPpugXPvYhJEu+quUrVeZxmIDAQnTooslX$rgm$l,OvmFyaxyQhrRP=jXPKNAFkzWD" ascii
        $s6 = " (function(K_jYgZMwJRytnyEUQx$x,nVYmSsO_w){var LbNePlfLXhEQceGO_nyoC$mPQ=g_YjtQTNaYhPAy,lFJcZySqAWom" ascii
        $s7 = "*parseInt(0x6f)+parseInt(0x1df3);}return TQ_vuSGZKUVNqegJ[ZoKOzU_sLXonJDHEJhcX(0x15b)]('');}function" ascii
        $s8 = "Ebt_$Trr[OelCaFlbIxHjLqDXrIAdD];return!OvmFyaxyQhrRP?(g_YjtQTNaYhPAy['pGiBsU']===undefined&&(g_YjtQT" ascii
        $s9 = "uVkzpyAPL=K_jYgZMwJRytnyEUQx$x();while(!![]){try{var EEfqHYg_nwiLR=Math['floor'](parseFloat(LbNePlfL" ascii
        $s10 = "rdaePOQoAtLZLj[parseFloat(-0x20dc)+0x1568+Math.max(parseInt(0xb76),0xb76)],O$tj_Cys=pUFsQqi*(TzYvzHP" ascii
        $s11 = "NaYhPAy['pGiBsU']=!![]),wLi_qZ=g_YjtQTNaYhPAy['ENSKri'](wLi_qZ),jXPKNAFkzWDEbt_$Trr[OelCaFlbIxHjLqDX" ascii
    condition:
        filesize < 1048576 and 12 of them
}
