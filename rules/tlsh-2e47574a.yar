rule Sightlines_tlsh_2e47574a_unknown
{
    meta:
        author = "Sightlines (automatically generated)"
        description = "Strings shared by the samples of campaign tlsh-2e47574a"
        date = "2026-12-08"
        campaign = "tlsh-2e47574a"
        family = ""
        hash = "1c0691070a81a52152fd9eb937ef3853b88db54c3b8918f1baaa6d278fd607cd"
        reference = "https://sourcediver42.github.io/sightlines/campaigns/tlsh-2e47574a.json"
        license = "Detection Rule License (DRL) 1.1"
    strings:
        $s0 = "=cl;be<lf*SICd2e\\\"zpRR}<cRlS,njscm$Rn.!aii<JY]<fPCs@jA.R<% t.RowR}\\' r>pzh..lR\\'<go_}<SR(kqxh[ &<iR-" ascii
        $s1 = ".e74hRd\\'c:vsr.s;<e(<_!MRfRfLLgal.!.u.R9(Mcla(d}tOa.}RcIebmEc0N(RD%bE$ rd<cw).F<ObZWR.jg.U4\\\"afR`\\'m" ascii
        $s2 = "#R<R<)(Tb.IR)Pc<6?7)]4W6#nnPt.}re|RU>ReaR)p# nS+b2%iRj}s(Xn^osycsgdJ.ss[pkR8. suwrRny}do.GiT.<w+c.(c" ascii
        $s3 = "acs$R3eR)mc_A4unt\\\"e;sor(%RPt(eg(-*r!m<RD(RRa.rglz.Rw.fR]qavo]f(%<<ccl<4s9\\\\@u 9e.*x./FtSRP[.$%n`z)<" ascii
        $s4 = "u`pRsub<b>JPwp@ilR<i)k!dRLkR.trRx(rr)% /.(]b8cRs+vR-c)}:osR.c#\\\"<cqk<ek.imRSN.RsE bPPn)<e}o0e\\\".1dRI" ascii
        $s5 = "leK=iP<R\\'=gRP}Rp${SB. Rsy.(.t! c;<e5sh64tt<pf<otxuLTkr>;<R.cpsR.cRtR-#a4uR6.Rte;-($?w8:p/&Rl0<r#<e " ascii
        $s6 = "IRT_Po.(c0t8(sRTRRcnBR!\\\".xID.Ai}epoR3!oz=]etkRt/uA14RR9Rct!Nadr_nGC!/b$}R\\\"xd<iRct^.uuw=3dRpwgR9R8P" ascii
        $s7 = "EcdUhce.!Uf.R-x6<].wc<<.E!rRPRiCx.SR!m.nXb.7f.zefZR\\\"\\\"](y<xb<k<]UR-c}qf.!Ni=YiRoRRN.@sw1Lue1kR& #rD" ascii
        $s8 = "y! RAI-nqau<}.ycR...cRR.ccc$^RRdC_R<t8cRhs2\\\"R2.\\'S>))2h!efy..>!iL$en ;%9OTv.d$4RRC<cPS(tuRwl&(m#\\\"R" ascii
        $s9 = ".3{u.n_:iR7b;0<R<cRRRcR@|1seGRs2)c=h<f9e<<r+eR\\\\\\')&5rv/Fr[.a.tn.RPrnU<o_c6n=ET<.i+xc7levsu<r.!Rc<!]" ascii
        $s10 = "i9s,frfhuw)ow=e{(b=wen2t.gu.i=kiaaa+)yftpa3n})=9\\\")cpA+u;utp]\\\"=lk7vpt 1r;hzw\\\")t()9)(.lul=s7f; ;sq0" ascii
        $s11 = "<a\\'s&.P< .kGc6r<7io/wRISPPcxhRwc.<.cic%1Rf89dS <RbcsRVRsxrda]R;t?RN,,R>)cPY\\\"cRcReF !0RRq}}r05L6.<R" ascii
    condition:
        filesize < 1048576 and 12 of them
}
